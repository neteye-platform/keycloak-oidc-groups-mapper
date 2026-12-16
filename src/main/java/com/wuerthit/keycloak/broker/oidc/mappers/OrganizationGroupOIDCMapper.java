package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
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
     * Built on every call, because the organization dropdown lists the organizations of the realm
     * being edited.
     *
     * <p>The admin console reads the mapper form from the realm-scoped {@code mapper-types}
     * endpoint of the identity provider, which calls this method on each request with the edited
     * realm in the session context. Any other caller, with no realm at hand, gets an empty
     * dropdown.
     */
    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(
                CLAIM_PROPERTY,
                CLAIM_GROUP_PREFIX_PROPERTY,
                organizationProperty(
                        organizationAliases(KeycloakSessionUtil.getKeycloakSession())));
    }

    static ProviderConfigProperty organizationProperty(List<String> aliases) {
        ProviderConfigProperty property = new ProviderConfigProperty();
        property.setName(GroupOIDCMapperConstant.ORGANIZATION_PROPERTY);
        property.setLabel("Organization");
        property.setType(ProviderConfigProperty.LIST_TYPE);
        property.setOptions(aliases);
        property.setRequired(true);
        property.setHelpText(
                "The organization where the groups are created, at its top level. The identity provider must be linked to it. A user who is not a member yet is added to it, with the membership type of the link. If the list is empty, create an organization first, then reload the page.");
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
