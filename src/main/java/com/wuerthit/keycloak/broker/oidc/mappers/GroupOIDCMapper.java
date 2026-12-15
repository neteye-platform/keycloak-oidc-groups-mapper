package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.broker.oidc.KeycloakOIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.*;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.utils.KeycloakSessionUtil;

public class GroupOIDCMapper extends AbstractClaimMapper {

    private static final Logger LOG = Logger.getLogger(GroupOIDCMapper.class);

    public static final String[] COMPATIBLE_PROVIDERS = {
        KeycloakOIDCIdentityProviderFactory.PROVIDER_ID, OIDCIdentityProviderFactory.PROVIDER_ID
    };
    private static final Set<IdentityProviderSyncMode> IDENTITY_PROVIDER_SYNC_MODES =
            new HashSet<>(Arrays.asList(IdentityProviderSyncMode.values()));

    private static final ProviderConfigProperty CLAIM_PROPERTY = new ProviderConfigProperty();
    private static final ProviderConfigProperty OVERRIDE_GROUP_PATH_PROPERTY =
            new ProviderConfigProperty();
    private static final ProviderConfigProperty CLAIM_GROUP_PREFIX_PROPERTY =
            new ProviderConfigProperty();

    static {
        // Claim in the token that contains the groups
        CLAIM_PROPERTY.setName(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY);
        CLAIM_PROPERTY.setLabel("Claim for group array");
        CLAIM_PROPERTY.setType(ProviderConfigProperty.STRING_TYPE);
        CLAIM_PROPERTY.setDefaultValue(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_DEFAULT);
        CLAIM_PROPERTY.setHelpText("The token's claim that contains the groups.");
        CLAIM_PROPERTY.setRequired(true);

        // Path to the groups in the token. Note that this group must be created
        // if it does not exist.
        OVERRIDE_GROUP_PATH_PROPERTY.setName(
                GroupOIDCMapperConstant.OVERRIDE_BASE_GROUP_PATH_PROPERTY);
        OVERRIDE_GROUP_PATH_PROPERTY.setLabel("Override base groups path");
        OVERRIDE_GROUP_PATH_PROPERTY.setType(ProviderConfigProperty.STRING_TYPE);
        OVERRIDE_GROUP_PATH_PROPERTY.setRequired(false);
        OVERRIDE_GROUP_PATH_PROPERTY.setHelpText(
                "Override group prefix path for the imported groups. If not specified, the IdP alias will be used. Note that already imported groups will not be removed if this parameter is changed. Used only when no destination organization is selected.");

        CLAIM_GROUP_PREFIX_PROPERTY.setName(GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY);
        CLAIM_GROUP_PREFIX_PROPERTY.setLabel("Claim group prefix");
        CLAIM_GROUP_PREFIX_PROPERTY.setType(ProviderConfigProperty.STRING_TYPE);
        CLAIM_GROUP_PREFIX_PROPERTY.setRequired(false);
        CLAIM_GROUP_PREFIX_PROPERTY.setHelpText(
                "The parent group in the claim that selects the destination organization. Only claim values under it are used, and it is removed from the group name: for example, 'acme' turns '/acme/admins' into the group 'admins'. If empty, the alias of the destination organization is used. Used only when Destination organization is selected.");
    }

    /**
     * Allows overriding the mapper's provider ID via the {@code OIDC_GROUPS_MAPPER_PROVIDER_ID}
     * environment variable, so an existing deployment can pin the ID it already persisted for
     * configured mappers (e.g. {@code neteye-oidc-groups-mapper}) across an upgrade, instead of
     * silently losing every mapper instance that references the old ID.
     */
    public static final String PROVIDER_ID_ENV_VAR = "OIDC_GROUPS_MAPPER_PROVIDER_ID";

    private static final String DEFAULT_PROVIDER_ID = "oidc-group-mapper";
    public static final String PROVIDER_ID = resolveProviderId();

    private static String resolveProviderId() {
        String override = System.getenv(PROVIDER_ID_ENV_VAR);
        return (override == null || override.isBlank()) ? DEFAULT_PROVIDER_ID : override.trim();
    }

    @Override
    public boolean supportsSyncMode(IdentityProviderSyncMode syncMode) {
        return IDENTITY_PROVIDER_SYNC_MODES.contains(syncMode);
    }

    /**
     * Built on every call, because the destination organization dropdown lists the organizations of
     * the realm being edited.
     *
     * <p>The admin console reads the mapper form from the realm-scoped {@code mapper-types}
     * endpoint of the identity provider, which calls this method on each request with the edited
     * realm in the session context. Any other caller, with no realm at hand, gets the realm fields
     * only.
     */
    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties(organizationAliases(KeycloakSessionUtil.getKeycloakSession()));
    }

    /**
     * The form fields for a realm with these organizations. Without organizations, the organization
     * fields would offer nothing to choose, so the form shows the realm fields only.
     */
    static List<ProviderConfigProperty> configProperties(List<String> organizationAliases) {
        // An organization whose alias is "-" cannot be told apart from the realm entry.
        List<String> selectable =
                organizationAliases.stream()
                        .filter(alias -> !GroupOIDCMapperConstant.NO_ORGANIZATION.equals(alias))
                        .collect(Collectors.toList());

        List<ProviderConfigProperty> properties =
                new ArrayList<>(List.of(CLAIM_PROPERTY, OVERRIDE_GROUP_PATH_PROPERTY));
        if (!selectable.isEmpty()) {
            properties.add(destinationOrganizationProperty(selectable));
            properties.add(CLAIM_GROUP_PREFIX_PROPERTY);
        }
        return properties;
    }

    static ProviderConfigProperty destinationOrganizationProperty(List<String> aliases) {
        // The "-" entry comes first: the admin console preselects the first option when there is
        // no default, and "-" keeps the groups in the realm.
        List<String> options = new ArrayList<>();
        options.add(GroupOIDCMapperConstant.NO_ORGANIZATION);
        options.addAll(aliases);

        ProviderConfigProperty property = new ProviderConfigProperty();
        property.setName(GroupOIDCMapperConstant.DESTINATION_ORGANIZATION_PROPERTY);
        property.setLabel("Destination organization");
        property.setType(ProviderConfigProperty.LIST_TYPE);
        property.setOptions(options);
        property.setDefaultValue(GroupOIDCMapperConstant.NO_ORGANIZATION);
        property.setRequired(false);
        property.setHelpText(
                "Where the groups are created. If you select '-', they are created in the realm, under the override base groups path. If you select an organization, only claim values under the claim group prefix are used. The prefix is removed from the name, and the groups are created at the top level of this organization. The identity provider must be linked to the organization. A user who is not a member yet is added to it, with the membership type of the link. Reload the page to see new organizations.");
        return property;
    }

    /** The aliases of the organizations in the realm of the session context, sorted. */
    static List<String> organizationAliases(KeycloakSession session) {
        if (session == null
                || session.getContext() == null
                || session.getContext().getRealm() == null) {
            return List.of();
        }

        try {
            OrganizationProvider provider = session.getProvider(OrganizationProvider.class);
            if (provider == null || !provider.isEnabled()) {
                return List.of();
            }
            return provider.getAllStream()
                    .map(OrganizationModel::getAlias)
                    .filter(Objects::nonNull)
                    .sorted()
                    .collect(Collectors.toList());
        } catch (RuntimeException e) {
            // Listing the organizations is a convenience for the form; failing it must not break
            // whoever asked for the properties.
            LOG.debugf(e, "Could not list the organizations for the mapper form");
            return List.of();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String[] getCompatibleProviders() {
        return COMPATIBLE_PROVIDERS;
    }

    @Override
    public String getDisplayCategory() {
        return "Group Mapper";
    }

    @Override
    public String getDisplayType() {
        return "OIDC Group Path Mapper";
    }

    @Override
    public String getHelpText() {
        return "This mapper allow to map groups from a claim in the OIDC token to a full Keycloak group path in the realm, or to groups in an organization.";
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        super.postInit(factory);

        // Once the database is migrated, warn about mapper settings that cannot work, so they show
        // up at startup rather than at the first login.
        factory.register(event -> {
            if (event instanceof PostMigrationEvent) {
                KeycloakModelUtils.runJobInTransaction(factory, MapperConfigCheck::checkAllMappers);
            }
        });
    }

    @Override
    public void importNewUser(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            IdentityProviderMapperModel mapperModel,
            BrokeredIdentityContext context) {
        warnAboutIgnoredSettings(realm, mapperModel);
        if (OrganizationGroupSync.targetsOrganization(mapperModel)) {
            syncOrganizationGroups(session, realm, user, mapperModel, context, false);
            return;
        }

        GroupOIDCMapperUtil factory =
                new GroupOIDCMapperUtil(
                        session, realm, mapperModel, context.getIdpConfig().getAlias());

        ArrayList<GroupModel> kcGroups =
                factory.createGroupsIfNotExist(getGroups(context, mapperModel));

        for (GroupModel kcGroup : kcGroups) {
            user.joinGroup(kcGroup);
        }
    }

    @Override
    public void updateBrokeredUser(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            IdentityProviderMapperModel mapperModel,
            BrokeredIdentityContext context) {
        warnAboutIgnoredSettings(realm, mapperModel);
        if (OrganizationGroupSync.targetsOrganization(mapperModel)) {
            syncOrganizationGroups(session, realm, user, mapperModel, context, true);
            return;
        }

        GroupOIDCMapperUtil factory =
                new GroupOIDCMapperUtil(
                        session, realm, mapperModel, context.getIdpConfig().getAlias());

        ArrayList<GroupModel> kcGroups =
                factory.createGroupsIfNotExist(getGroups(context, mapperModel));

        // Only the memberships below the managed parent path are re-synced from the token; every
        // other group the user belongs to is none of this mapper's business.
        Set<String> claimedGroupIds = new HashSet<>();
        for (GroupModel kcGroup : kcGroups) {
            claimedGroupIds.add(kcGroup.getId());
        }

        List<GroupModel> staleGroups =
                user.getGroupsStream()
                        .filter(factory::isManagedGroup)
                        .filter(group -> !claimedGroupIds.contains(group.getId()))
                        .collect(Collectors.toList());

        for (GroupModel staleGroup : staleGroups) {
            user.leaveGroup(staleGroup);
        }

        for (GroupModel kcGroup : kcGroups) {
            user.joinGroup(kcGroup);
        }
    }

    private void syncOrganizationGroups(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            IdentityProviderMapperModel mapperModel,
            BrokeredIdentityContext context,
            boolean removeUnclaimed) {
        OrganizationGroupSync sync =
                OrganizationGroupSync.forMapper(
                        session, realm, mapperModel, context.getIdpConfig());
        if (sync == null) {
            return;
        }

        List<GroupModel> claimed = sync.joinClaimedGroups(user, getGroups(context, mapperModel));
        if (removeUnclaimed) {
            sync.leaveUnclaimedGroups(user, claimed);
        }
    }

    /**
     * Whether the mapper may put the user in {@code group}: a group granting admin roles needs the
     * identity provider to allow admin role mapping, as for Keycloak's own group mappers.
     */
    static boolean mayJoin(
            KeycloakSession session,
            RealmModel realm,
            GroupModel group,
            IdentityProviderMapperModel mapperModel) {
        return isAdminGroupJoinAllowed(session, realm, group, mapperModel);
    }

    private static void warnAboutIgnoredSettings(
            RealmModel realm, IdentityProviderMapperModel mapperModel) {
        for (String warning : ignoredSettings(mapperModel.getConfig())) {
            MapperWarnings.warnOnce(realm, mapperModel, warning);
        }
    }

    /**
     * Describes the settings of the mapper that have no effect with its destination, so a likely
     * mistake does not go unnoticed.
     */
    static List<String> ignoredSettings(Map<String, String> config) {
        List<String> warnings = new ArrayList<>();
        if (config == null) {
            return warnings;
        }

        boolean organization = !isBlank(OrganizationGroupSync.destinationAlias(config));
        if (organization
                && !isBlank(
                        config.get(GroupOIDCMapperConstant.OVERRIDE_BASE_GROUP_PATH_PROPERTY))) {
            warnings.add(
                    "the override base groups path is ignored, because a destination organization is selected.");
        }
        if (!organization
                && !isBlank(config.get(GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY))) {
            warnings.add(
                    "the claim group prefix is ignored, because no destination organization is selected.");
        }
        return warnings;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private ArrayList<String> getGroups(
            BrokeredIdentityContext context, IdentityProviderMapperModel mapperModel) {
        Map<String, String> config = mapperModel.getConfig();
        String group_mapper = config.get(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY);

        Object groups = getClaimValue(context, group_mapper);
        ArrayList<String> groupsString = new ArrayList<String>();

        if (groups instanceof ArrayList) {
            for (Object group : (ArrayList<?>) groups) {
                if (group instanceof String) {
                    groupsString.add((String) group);
                }
            }
        } else if (groups instanceof String) {
            groupsString.add((String) groups);
        }
        return groupsString;
    }
}
