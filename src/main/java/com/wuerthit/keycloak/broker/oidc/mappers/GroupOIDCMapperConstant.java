package com.wuerthit.keycloak.broker.oidc.mappers;

public class GroupOIDCMapperConstant {

    public static final String GROUP_CLAIM_NAME_PROPERTY = "group_claim";
    public static final String GROUP_CLAIM_NAME_DEFAULT = "groups";
    public static final String OVERRIDE_BASE_GROUP_PATH_PROPERTY = "override_group_path";

    /**
     * Alias of the organization the groups go to. Empty keeps the realm behaviour; set, the groups
     * are created at the top level of that organization instead.
     */
    public static final String DESTINATION_ORGANIZATION_PROPERTY = "organization";

    /**
     * The value of the destination organization dropdown that keeps the groups in the realm. The
     * admin console shows list values as they are, so an empty value would show as a blank entry.
     * An empty or missing value, as saved by earlier versions, means the same.
     */
    public static final String NO_ORGANIZATION = "None";

    /**
     * Parent group in the claim that selects the destination organization. Only the claim values
     * below it are mapped, and it is stripped from their names. Empty means the alias of the
     * destination organization.
     */
    public static final String CLAIM_GROUP_PREFIX_PROPERTY = "claim_group_prefix";

    /**
     * Attribute recording, on an organization group, the ids of the mappers that joined users to
     * it. A mapper only removes a user from groups that carry its own id, so memberships in other
     * groups survive a login.
     */
    public static final String MANAGED_BY_MAPPER_ATTRIBUTE = "oidc-group-mapper.managed-by";
}
