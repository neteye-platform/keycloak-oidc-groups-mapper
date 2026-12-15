package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelException;
import org.keycloak.models.OrganizationIdentityProviderLinkModel;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.representations.idm.MembershipType;

/**
 * Maps the claimed groups into the top level of an organization, for a mapper whose destination
 * organization is set.
 *
 * <p>Only the claim values below the claim group prefix are used, and the prefix is stripped from
 * their names: with the prefix {@code acme}, {@code acme/admins} becomes the organization group
 * {@code admins}.
 *
 * <p>A claimed group that already exists at the top level of the organization is used as it is, so
 * administrators can create standard groups in every organization. The groups the mapper joins are
 * marked with its id, and a later login only removes the user from groups carrying that mark.
 */
class OrganizationGroupSync {

    private static final Logger LOG = Logger.getLogger(OrganizationGroupSync.class);

    private final KeycloakSession session;
    private final RealmModel realm;
    private final OrganizationProvider provider;
    private final OrganizationModel organization;
    private final IdentityProviderModel idp;
    private final IdentityProviderMapperModel mapperModel;

    private OrganizationGroupSync(
            KeycloakSession session,
            RealmModel realm,
            OrganizationProvider provider,
            OrganizationModel organization,
            IdentityProviderModel idp,
            IdentityProviderMapperModel mapperModel) {
        this.session = session;
        this.realm = realm;
        this.provider = provider;
        this.organization = organization;
        this.idp = idp;
        this.mapperModel = mapperModel;
    }

    /** Whether the mapper has a destination organization, i.e. does not map into the realm. */
    static boolean targetsOrganization(IdentityProviderMapperModel mapperModel) {
        return !isBlank(destinationAlias(mapperModel.getConfig()));
    }

    /**
     * The alias of the destination organization, or {@code null} when the groups stay in the realm:
     * the value is missing, empty, or {@link GroupOIDCMapperConstant#NO_ORGANIZATION}.
     */
    static String destinationAlias(Map<String, String> config) {
        String alias = config == null ? null : config.get(destinationKey());
        if (alias == null) {
            return null;
        }
        alias = alias.trim();
        return alias.isEmpty() || GroupOIDCMapperConstant.NO_ORGANIZATION.equals(alias)
                ? null
                : alias;
    }

    private static String destinationKey() {
        return GroupOIDCMapperConstant.DESTINATION_ORGANIZATION_PROPERTY;
    }

    /**
     * Resolves the destination organization of the mapper, or returns {@code null} after logging
     * why the mapper cannot map into it this time.
     */
    static OrganizationGroupSync forMapper(
            KeycloakSession session,
            RealmModel realm,
            IdentityProviderMapperModel mapperModel,
            IdentityProviderModel idp) {
        Destination destination =
                resolveDestination(session, destinationAlias(mapperModel.getConfig()), idp);
        if (destination.problem() != null) {
            // The same text as the startup check, so the problem is logged only once.
            MapperWarnings.warnOnce(realm, mapperModel, destination.problem());
            return null;
        }
        return new OrganizationGroupSync(
                session,
                realm,
                destination.provider(),
                destination.organization(),
                idp,
                mapperModel);
    }

    /**
     * The destination organization of a mapper, resolved once: either the organization and its
     * provider, or the problem that keeps the mapper from using it.
     */
    record Destination(
            OrganizationProvider provider, OrganizationModel organization, String problem) {

        private static Destination problem(String problem) {
            return new Destination(null, null, problem);
        }
    }

    /**
     * Resolves {@code alias} as the destination organization of a mapper on {@code idp}. Needs the
     * realm of the mapper in the session context.
     */
    static Destination resolveDestination(
            KeycloakSession session, String alias, IdentityProviderModel idp) {
        OrganizationProvider provider = session.getProvider(OrganizationProvider.class);
        if (provider == null || !provider.isEnabled()) {
            return Destination.problem("organizations are disabled in the realm.");
        }

        OrganizationModel organization = provider.getByAlias(alias);
        if (organization == null) {
            return Destination.problem("there is no organization with the alias '" + alias + "'.");
        }
        if (!organization.isEnabled()) {
            return Destination.problem("organization '" + alias + "' is disabled.");
        }
        if (idp == null || !idp.isLinkedToOrganization(organization.getId())) {
            String idpAlias = idp == null ? null : idp.getAlias();
            return Destination.problem(
                    "identity provider '"
                            + idpAlias
                            + "' is not linked to organization '"
                            + alias
                            + "'.");
        }
        return new Destination(provider, organization, null);
    }

    /**
     * Joins the organization groups for the claimed values, creating the missing ones. A user who
     * is not a member of the organization yet is added to it first, but only when the token claims
     * at least one value under the prefix.
     *
     * @return the groups the user is meant to be in after this login
     */
    List<GroupModel> joinClaimedGroups(UserModel user, List<String> claimedValues) {
        String prefix = claimGroupPrefix(mapperModel.getConfig(), organization.getAlias());
        List<String> names = groupNames(claimedValues, prefix);
        if (names.isEmpty()) {
            return List.of();
        }
        if (!organization.isMember(user) && !addMember(user)) {
            return List.of();
        }

        // Loaded once per login, not once per claimed value.
        Map<String, GroupModel> existing =
                provider.getTopLevelGroups(organization, null, null)
                        .collect(
                                Collectors.toMap(
                                        GroupModel::getName,
                                        Function.identity(),
                                        (first, second) -> first));

        List<GroupModel> groups = new ArrayList<>();
        for (String name : names) {
            GroupModel group = existing.get(name);
            if (group == null) {
                group = provider.createGroup(organization, name, null);
            }
            if (!GroupOIDCMapper.mayJoin(session, realm, group, mapperModel)) {
                continue;
            }
            markAsManaged(group);
            user.joinGroup(group);
            groups.add(group);
        }
        return groups;
    }

    /**
     * Adds the user to the organization with the membership type of the link to the identity
     * provider, as Keycloak's own first broker login step does. Unlike that step, it does not check
     * the automatic membership setting or the organization domains: the claim decides.
     */
    private boolean addMember(UserModel user) {
        OrganizationIdentityProviderLinkModel link =
                provider.getIdentityProviderLink(organization, idp);
        boolean managed = link != null && link.getMembershipType() == MembershipType.MANAGED;
        try {
            boolean added =
                    managed
                            ? provider.addManagedMember(organization, user)
                            : provider.addMember(organization, user);
            LOG.debugf(
                    "Mapper '%s' added user '%s' to organization '%s' (%s).",
                    mapperModel.getName(),
                    user.getUsername(),
                    organization.getAlias(),
                    managed ? "managed" : "unmanaged");
            return added || organization.isMember(user);
        } catch (ModelException e) {
            MapperWarnings.warnOnce(
                    realm,
                    mapperModel,
                    "could not add users to organization '"
                            + organization.getAlias()
                            + "': "
                            + e.getMessage());
            return false;
        }
    }

    /**
     * Removes the user from the groups this mapper manages in the organization that are not in
     * {@code keep}. Groups the mapper did not mark are left alone.
     */
    void leaveUnclaimedGroups(UserModel user, List<GroupModel> keep) {
        Set<String> keepIds = keep.stream().map(GroupModel::getId).collect(Collectors.toSet());

        List<GroupModel> stale =
                provider.getOrganizationGroupsByMember(organization, user)
                        .filter(this::isManaged)
                        .filter(group -> !keepIds.contains(group.getId()))
                        .collect(Collectors.toList());

        for (GroupModel group : stale) {
            user.leaveGroup(group);
        }
    }

    private boolean isManaged(GroupModel group) {
        return group.getAttributeStream(GroupOIDCMapperConstant.MANAGED_BY_MAPPER_ATTRIBUTE)
                .anyMatch(mapperModel.getId()::equals);
    }

    private void markAsManaged(GroupModel group) {
        if (isManaged(group)) {
            return;
        }
        List<String> managers =
                group.getAttributeStream(GroupOIDCMapperConstant.MANAGED_BY_MAPPER_ATTRIBUTE)
                        .collect(Collectors.toCollection(ArrayList::new));
        managers.add(mapperModel.getId());
        group.setAttribute(GroupOIDCMapperConstant.MANAGED_BY_MAPPER_ATTRIBUTE, managers);
    }

    /**
     * The claim group prefix of the mapper, without leading or trailing slashes. Empty falls back
     * to the alias of the destination organization.
     */
    static String claimGroupPrefix(Map<String, String> config, String organizationAlias) {
        String prefix =
                config == null
                        ? null
                        : config.get(GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY);
        prefix = trimSlashes(prefix);
        return isBlank(prefix) ? trimSlashes(organizationAlias) : prefix;
    }

    /**
     * The organization group names for the claimed values: the values below {@code prefix}, with
     * the prefix stripped and any remaining slash flattened. Duplicates are dropped.
     */
    static List<String> groupNames(List<String> claimedValues, String prefix) {
        Set<String> names = new LinkedHashSet<>();
        for (String value : claimedValues) {
            String remainder = stripPrefix(value, prefix);
            if (remainder != null) {
                names.add(GroupOIDCMapperUtil.sanitizeGroupName(remainder));
            }
        }
        return new ArrayList<>(names);
    }

    /**
     * The part of {@code value} below {@code prefix}, or {@code null} when the value is not below
     * it. The match is on whole path segments: {@code acme} matches {@code acme/admins} but not
     * {@code acme2/admins}. A value equal to the prefix has nothing below it and returns {@code
     * null} too.
     */
    static String stripPrefix(String value, String prefix) {
        String path = trimSlashes(value);
        String parent = trimSlashes(prefix);
        if (isBlank(path) || isBlank(parent) || !path.startsWith(parent + "/")) {
            return null;
        }

        String remainder = trimSlashes(path.substring(parent.length() + 1));
        return isBlank(remainder) ? null : remainder;
    }

    private static String trimSlashes(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        int start = 0;
        int end = trimmed.length();
        while (start < end && trimmed.charAt(start) == '/') {
            start++;
        }
        while (end > start && trimmed.charAt(end - 1) == '/') {
            end--;
        }
        return trimmed.substring(start, end);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
