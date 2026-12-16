package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.List;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.utils.KeycloakSessionUtil;

/**
 * Maps the claimed groups under a prefix to groups at the top level of an organization, and adds
 * the user to the organization when needed.
 */
public class OrganizationGroupOIDCMapper extends AbstractGroupClaimMapper {

    public static final String PROVIDER_ID = "oidc-organization-group-mapper";

    private static final Logger LOG = Logger.getLogger(OrganizationGroupOIDCMapper.class);

    private static final ProviderConfigProperty CLAIM_PROPERTY = claimProperty();
    private static final ProviderConfigProperty CLAIM_GROUP_PREFIX_PROPERTY =
            new ProviderConfigProperty();

    static {
        CLAIM_GROUP_PREFIX_PROPERTY.setName(GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY);
        CLAIM_GROUP_PREFIX_PROPERTY.setLabel("Claim group prefix");
        CLAIM_GROUP_PREFIX_PROPERTY.setType(ProviderConfigProperty.STRING_TYPE);
        CLAIM_GROUP_PREFIX_PROPERTY.setRequired(false);
        CLAIM_GROUP_PREFIX_PROPERTY.setHelpText(
                "The parent group in the claim that selects the organization. Only claim values under it are used, and it is removed from the group name: for example, 'acme' turns '/acme/admins' into the group 'admins'. If empty, the alias of the organization is used.");
    }

    /**
     * The admin console builds the "Add mapper" list and the mapper form from the {@code
     * mapper-types} endpoint of one identity provider. This pattern finds that identity provider in
     * the request path.
     */
    private static final Pattern MAPPER_TYPES_PATH =
            Pattern.compile("(?:.*/)?identity-provider/instances/([^/]+)/mapper-types/?");

    private static final String[] NO_PROVIDERS = {};

    /**
     * In the "Add mapper" list of an identity provider, this mapper type shows only where it can
     * work: organizations are enabled and the identity provider is linked to one. It also shows
     * when the identity provider already has a mapper of this type, because the admin console
     * cannot open a mapper whose type is missing from the list. Any other caller gets the
     * compatible providers as usual.
     */
    @Override
    public String[] getCompatibleProviders() {
        KeycloakSession session = KeycloakSessionUtil.getKeycloakSession();
        IdentityProviderModel idp = formIdentityProvider(session);
        if (idp == null
                || hasMapperOfThisType(session, idp)
                || !linkedOrganizationAliases(session, idp).isEmpty()) {
            return super.getCompatibleProviders();
        }
        return NO_PROVIDERS;
    }

    /**
     * Built on every call, because the organization dropdown lists the organizations linked to the
     * identity provider of the form. Any other caller gets an empty dropdown.
     */
    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        KeycloakSession session = KeycloakSessionUtil.getKeycloakSession();
        IdentityProviderModel idp = formIdentityProvider(session);
        return List.of(
                CLAIM_PROPERTY,
                CLAIM_GROUP_PREFIX_PROPERTY,
                organizationProperty(
                        idp == null ? List.of() : linkedOrganizationAliases(session, idp)));
    }

    static final String ORGANIZATION_HELP =
            "The organization where the groups are created, at its top level. The list shows the organizations linked to this identity provider. A user who is not a member yet is added to it, with the membership type of the link.";

    static final String NO_ORGANIZATION_HELP =
            "No organization is linked to this identity provider, or organizations are disabled. A mapper saved now does nothing.";

    /** The name of the notice that replaces an empty dropdown. The form never saves it. */
    static final String ORGANIZATION_NOTICE_PROPERTY = "organization_notice";

    /**
     * The organization dropdown, or a notice when there is no organization to list. The list is
     * empty only when the type stays offered for an existing mapper, after the organizations were
     * disabled or the links removed.
     *
     * <p>The admin console has no read-only text field. A {@code Url} field shows its label and
     * help text with no input, and so saves nothing. With no value, its link points to the current
     * page, and the saved organization of an existing mapper stays untouched.
     */
    static ProviderConfigProperty organizationProperty(List<String> aliases) {
        ProviderConfigProperty property = new ProviderConfigProperty();
        property.setLabel("Organization");
        if (aliases.isEmpty()) {
            property.setName(ORGANIZATION_NOTICE_PROPERTY);
            property.setType(ProviderConfigProperty.URL_TYPE);
            property.setHelpText(NO_ORGANIZATION_HELP);
            return property;
        }
        property.setName(GroupOIDCMapperConstant.ORGANIZATION_PROPERTY);
        property.setType(ProviderConfigProperty.LIST_TYPE);
        property.setOptions(aliases);
        property.setRequired(true);
        property.setHelpText(ORGANIZATION_HELP);
        return property;
    }

    /** The identity provider in the path of a {@code mapper-types} request, or null. */
    static String formIdentityProviderAlias(String path) {
        if (path == null) {
            return null;
        }
        Matcher matcher = MAPPER_TYPES_PATH.matcher(path);
        return matcher.matches() ? matcher.group(1) : null;
    }

    /**
     * The identity provider whose mapper types the current request lists, or null when the request
     * is not a {@code mapper-types} request of the admin API.
     */
    private static IdentityProviderModel formIdentityProvider(KeycloakSession session) {
        if (session == null
                || session.getContext() == null
                || session.getContext().getRealm() == null) {
            return null;
        }

        try {
            KeycloakUriInfo uri = session.getContext().getUri();
            String alias = formIdentityProviderAlias(uri == null ? null : uri.getPath());
            return alias == null ? null : session.identityProviders().getByAlias(alias);
        } catch (RuntimeException e) {
            // Outside an HTTP request there is no path to read.
            LOG.debugf(e, "Could not read the identity provider of the mapper form");
            return null;
        }
    }

    private static boolean hasMapperOfThisType(KeycloakSession session, IdentityProviderModel idp) {
        return session.identityProviders()
                .getMappersByAliasStream(idp.getAlias())
                .anyMatch(mapper -> PROVIDER_ID.equals(mapper.getIdentityProviderMapper()));
    }

    /**
     * The aliases of the organizations linked to {@code idp}, sorted. Empty when organizations are
     * disabled in the realm.
     */
    private static List<String> linkedOrganizationAliases(
            KeycloakSession session, IdentityProviderModel idp) {
        try {
            OrganizationProvider provider = session.getProvider(OrganizationProvider.class);
            if (provider == null || !provider.isEnabled()) {
                return List.of();
            }
            return provider.getAllStream()
                    .filter(organization -> idp.isLinkedToOrganization(organization.getId()))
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
    public String getDisplayType() {
        return "OIDC Organization Group Mapper";
    }

    @Override
    public String getHelpText() {
        return "Maps the groups under a prefix in a claim of the OIDC token to groups at the top level of an organization.";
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
        syncOrganizationGroups(session, realm, user, mapperModel, context, false);
    }

    @Override
    public void updateBrokeredUser(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            IdentityProviderMapperModel mapperModel,
            BrokeredIdentityContext context) {
        syncOrganizationGroups(session, realm, user, mapperModel, context, true);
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
}
