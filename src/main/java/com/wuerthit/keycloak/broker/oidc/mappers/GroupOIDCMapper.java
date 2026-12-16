package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.*;
import org.keycloak.provider.ProviderConfigProperty;

/** Maps the claimed groups to Keycloak groups in the realm, below a parent path. */
public class GroupOIDCMapper extends AbstractGroupClaimMapper {

    private static final List<ProviderConfigProperty> mapperConfigProperties =
            new ArrayList<ProviderConfigProperty>();

    static {
        // Claim in the token that contains the groups
        mapperConfigProperties.add(claimProperty());

        // Path to the groups in the token. Note that this group must be created
        // if it does not exist.
        ProviderConfigProperty overrideGroupsPath = new ProviderConfigProperty();
        overrideGroupsPath.setName(GroupOIDCMapperConstant.OVERRIDE_BASE_GROUP_PATH_PROPERTY);
        overrideGroupsPath.setLabel("Override base groups path");
        overrideGroupsPath.setType(ProviderConfigProperty.STRING_TYPE);
        overrideGroupsPath.setRequired(false);
        overrideGroupsPath.setHelpText(
                "Override group prefix path for the imported groups. If not specified, the IdP alias will be used. Note that already imported groups will not be removed if this parameter is changed.");
        mapperConfigProperties.add(overrideGroupsPath);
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
    public List<ProviderConfigProperty> getConfigProperties() {
        return mapperConfigProperties;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "OIDC Group Path Mapper";
    }

    @Override
    public String getHelpText() {
        return "This mapper allow to map groups from a claim in the OIDC token to a full Keycloak group path in the realm.";
    }

    @Override
    public void importNewUser(
            KeycloakSession session,
            RealmModel realm,
            UserModel user,
            IdentityProviderMapperModel mapperModel,
            BrokeredIdentityContext context) {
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
}
