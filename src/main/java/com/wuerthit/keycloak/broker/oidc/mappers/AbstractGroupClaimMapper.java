package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.Set;
import org.keycloak.broker.oidc.KeycloakOIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderSyncMode;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * What the realm group mapper and the organization group mapper share: the identity providers they
 * work with, the sync modes, and the reading of the group claim.
 */
public abstract class AbstractGroupClaimMapper extends AbstractClaimMapper {

    public static final String[] COMPATIBLE_PROVIDERS = {
        KeycloakOIDCIdentityProviderFactory.PROVIDER_ID, OIDCIdentityProviderFactory.PROVIDER_ID
    };
    private static final Set<IdentityProviderSyncMode> IDENTITY_PROVIDER_SYNC_MODES =
            EnumSet.allOf(IdentityProviderSyncMode.class);

    /** The "Claim for group array" field, the same in both forms. */
    static ProviderConfigProperty claimProperty() {
        ProviderConfigProperty property = new ProviderConfigProperty();
        property.setName(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY);
        property.setLabel("Claim for group array");
        property.setType(ProviderConfigProperty.STRING_TYPE);
        property.setDefaultValue(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_DEFAULT);
        property.setHelpText("The token's claim that contains the groups.");
        property.setRequired(true);
        return property;
    }

    @Override
    public boolean supportsSyncMode(IdentityProviderSyncMode syncMode) {
        return IDENTITY_PROVIDER_SYNC_MODES.contains(syncMode);
    }

    @Override
    public String[] getCompatibleProviders() {
        return COMPATIBLE_PROVIDERS;
    }

    @Override
    public String getDisplayCategory() {
        return "Group Mapper";
    }

    /** The string values of the group claim, whether the claim is an array or a single string. */
    protected ArrayList<String> getGroups(
            BrokeredIdentityContext context, IdentityProviderMapperModel mapperModel) {
        String claim =
                mapperModel.getConfig().get(GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY);

        Object groups = getClaimValue(context, claim);
        ArrayList<String> groupsString = new ArrayList<>();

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
}
