package com.wuerthit.keycloak.broker.oidc.mappers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertIterableEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.wuerthit.keycloak.broker.oidc.mappers.support.BrokeredLogin;
import com.wuerthit.keycloak.broker.oidc.mappers.support.KeycloakAdminApi;
import com.wuerthit.keycloak.broker.oidc.mappers.support.MockOidcProvider;
import java.io.File;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/**
 * Integration tests for the mapper against a real Keycloak.
 *
 * <p>Everything the test needs runs locally: a Keycloak container with the packaged jar dropped
 * into {@code /opt/keycloak/providers}, and an in-JVM mock identity provider. There is no NetEye,
 * no Icingaweb2 and no browser — the mapper's contract is the group membership it produces in
 * Keycloak, and that is what is asserted here.
 *
 * <p>Keycloak is started once for the whole class; each test gets its own realm so the cases cannot
 * contaminate one another.
 */
class GroupOIDCMapperIT {

    private static final String ADMIN_USERNAME = "admin";
    private static final String ADMIN_PASSWORD = "admin";
    private static final String IDP_ALIAS = "neteye-test-oidc";
    private static final String USERNAME = "test-user";

    private static GenericContainer<?> keycloak;
    private static MockOidcProvider idp;
    private static KeycloakAdminApi admin;
    private static BrokeredLogin login;

    /** Realm of the test currently running; dropped afterwards. */
    private String realm;

    @BeforeAll
    static void startFixture() throws Exception {
        idp = new MockOidcProvider();

        // Keycloak calls the identity provider from inside its container, and
        // the issuer must be identical on both sides, so both use the address
        // Testcontainers exposes; MockOidcProvider maps it back to localhost
        // for the calls the test JVM makes itself.
        Testcontainers.exposeHostPorts(idp.port());
        idp.setBaseUrl("http://host.testcontainers.internal:" + idp.port());

        File mapperJar =
                new File(requiredProperty("mapper.jar", "run `mvn verify`, not `mvn test`"));
        assertTrue(mapperJar.isFile(), "The mapper jar is missing at " + mapperJar);

        String keycloakVersion =
                requiredProperty(
                        "keycloak.version",
                        "run `mvn verify`, or pass -Dkeycloak.version with the value from the pom");

        keycloak =
                new GenericContainer<>("quay.io/keycloak/keycloak:" + keycloakVersion)
                        .withCopyFileToContainer(
                                MountableFile.forHostPath(mapperJar.toPath()),
                                "/opt/keycloak/providers/keycloak-oidc-group-mapper.jar")
                        .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", ADMIN_USERNAME)
                        .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASSWORD)
                        .withEnv("KC_HOSTNAME_STRICT", "false")
                        .withEnv("KC_HTTP_ENABLED", "true")
                        .withCommand("start-dev")
                        .withExposedPorts(8080)
                        .waitingFor(Wait.forHttp("/realms/master").forPort(8080).forStatusCode(200))
                        .withStartupTimeout(Duration.ofMinutes(3));
        keycloak.start();

        String keycloakBaseUrl =
                "http://" + keycloak.getHost() + ":" + keycloak.getMappedPort(8080);
        admin = new KeycloakAdminApi(keycloakBaseUrl, ADMIN_USERNAME, ADMIN_PASSWORD);
        login = new BrokeredLogin(keycloakBaseUrl, idp);
    }

    @AfterAll
    static void stopFixture() {
        if (keycloak != null) {
            keycloak.stop();
        }
        if (idp != null) {
            idp.close();
        }
    }

    @AfterEach
    void dropRealm() throws Exception {
        if (realm != null) {
            admin.deleteRealm(realm);
            realm = null;
        }
    }

    /**
     * The value of a system property the build is expected to pass, failing with {@code hint} when
     * it is missing or blank.
     *
     * <p>Without this, a missing or blank value fails later and less clearly: {@code new
     * File(null)} throws a bare NullPointerException, and an empty Keycloak version builds an image
     * reference with no tag. Neither says how to run the test properly.
     */
    private static String requiredProperty(String name, String hint) {
        String value = System.getProperty(name);
        assertTrue(
                value != null && !value.isBlank(),
                "The " + name + " system property is unset or blank; " + hint);
        return value;
    }

    /**
     * Builds an isolated realm wired to the mock provider.
     *
     * <p>The realm name doubles as the OIDC client_id at the mock, which is how a single mock
     * instance can serve every test with different claims.
     *
     * @param groupsClaim value of the groups claim, or {@code null} to omit it
     */
    private void givenRealm(TestInfo testInfo, Object groupsClaim, String overrideGroupPath)
            throws Exception {
        realm = testInfo.getTestMethod().orElseThrow().getName().toLowerCase(Locale.ROOT);

        idp.registerClient(realm, USERNAME, groupsClaim);
        admin.createRealm(realm);
        admin.createIdentityProvider(realm, IDP_ALIAS, realm, idp.baseUrl());
        admin.createGroupMapper(realm, IDP_ALIAS, "groups", overrideGroupPath);
        admin.createPublicClient(realm, "test-client", BrokeredLogin.REDIRECT_URI);
    }

    /**
     * Builds an isolated realm with organizations enabled, and an organization linked to the
     * identity provider. The mapper sends the groups to that organization.
     *
     * <p>The link keeps Keycloak's default automatic membership, so the first login makes the user
     * a member of the organization.
     *
     * @param claimGroupPrefix the {@code claim_group_prefix} config, or {@code null} to leave it
     *     unset so the mapper falls back to the organization alias
     * @return the id of the organization
     */
    private String givenOrganizationRealm(
            TestInfo testInfo,
            Object groupsClaim,
            String organizationAlias,
            String claimGroupPrefix)
            throws Exception {
        realm = testInfo.getTestMethod().orElseThrow().getName().toLowerCase(Locale.ROOT);

        idp.registerClient(realm, USERNAME, groupsClaim);
        admin.createRealm(realm);
        admin.enableOrganizations(realm);
        admin.createIdentityProvider(realm, IDP_ALIAS, realm, idp.baseUrl());
        String organizationId = admin.createOrganization(realm, organizationAlias);
        admin.linkIdentityProvider(realm, organizationId, IDP_ALIAS);

        admin.createOrganizationGroupMapper(
                realm, IDP_ALIAS, "groups", "groups", organizationAlias, claimGroupPrefix);
        admin.createPublicClient(realm, "test-client", BrokeredLogin.REDIRECT_URI);
        return organizationId;
    }

    private List<String> userOrganizationGroupNames(String organizationId) throws Exception {
        List<String> names = admin.findOrganizationGroupNames(realm, organizationId, USERNAME);
        names.sort(String::compareTo);
        return names;
    }

    private void whenUserLogsIn() throws Exception {
        login.login(realm, "test-client", IDP_ALIAS);
    }

    private List<String> userGroupPaths() throws Exception {
        List<String> paths = admin.findUserGroupPaths(realm, USERNAME);
        paths.sort(String::compareTo);
        return paths;
    }

    @Test
    @DisplayName("A first login creates the claimed groups under the parent path and joins them")
    void firstLoginCreatesAndJoinsTheClaimedGroups(TestInfo testInfo) throws Exception {
        givenRealm(testInfo, List.of("group1", "group2"), "/parent-group");

        whenUserLogsIn();

        assertIterableEquals(
                List.of("/parent-group/group1", "/parent-group/group2"), userGroupPaths());
    }

    @Test
    @DisplayName("A slash inside a claimed group name is flattened, not read as nesting")
    void aSlashInTheGroupNameIsFlattened(TestInfo testInfo) throws Exception {
        givenRealm(testInfo, List.of("team/sub"), "/parent-group");

        whenUserLogsIn();

        assertIterableEquals(List.of("/parent-group/team-sub"), userGroupPaths());
    }

    @Test
    @DisplayName("Without override_group_path the IdP alias is used as the parent path")
    void withoutAnOverrideTheIdpAliasIsTheParentPath(TestInfo testInfo) throws Exception {
        givenRealm(testInfo, List.of("group1"), null);

        whenUserLogsIn();

        assertIterableEquals(List.of("/" + IDP_ALIAS + "/group1"), userGroupPaths());
    }

    @Test
    @DisplayName("A missing groups claim leaves the user without groups but still logs them in")
    void aMissingClaimLeavesTheUserWithoutGroups(TestInfo testInfo) throws Exception {
        givenRealm(testInfo, null, "/parent-group");

        whenUserLogsIn();

        assertEquals(List.of(), userGroupPaths());
    }

    /**
     * {@code updateBrokeredUser} re-syncs only the memberships below the parent path it manages: a
     * group the token no longer claims is dropped, while a group assigned elsewhere (by an
     * administrator, by another mapper) survives the login.
     */
    @Test
    @DisplayName("A re-login re-syncs the claimed groups and keeps unrelated memberships")
    void aReloginResyncsGroupsAndKeepsUnrelatedMemberships(TestInfo testInfo) throws Exception {
        givenRealm(testInfo, List.of("group1"), "/parent-group");
        whenUserLogsIn();
        assertIterableEquals(List.of("/parent-group/group1"), userGroupPaths());

        // A membership this mapper does not manage, plus a change upstream.
        admin.joinGroupByPath(realm, USERNAME, "/manually-assigned");
        idp.registerClient(realm, USERNAME, List.of("group2"));

        whenUserLogsIn();

        assertIterableEquals(
                List.of("/manually-assigned", "/parent-group/group2"), userGroupPaths());
    }

    /** The realm mapper keeps the form it had before the organization mapper existed. */
    @Test
    @DisplayName("Each mapper type shows its own form")
    void eachMapperTypeShowsItsOwnForm(TestInfo testInfo) throws Exception {
        givenOrganizationRealm(testInfo, List.of(), "acme", null);

        assertIterableEquals(
                List.of("group_claim", "override_group_path"),
                admin.findMapperPropertyNames(realm, IDP_ALIAS, GroupOIDCMapper.PROVIDER_ID));
        assertIterableEquals(
                List.of("group_claim", "claim_group_prefix", "organization"),
                admin.findMapperPropertyNames(
                        realm, IDP_ALIAS, OrganizationGroupOIDCMapper.PROVIDER_ID));
    }

    /**
     * The "Add mapper" list of an identity provider offers the organization mapper only where it
     * can work, and its dropdown lists only the organizations linked to that identity provider. The
     * list is read from the same endpoint the admin console uses.
     */
    @Test
    @DisplayName("The organization mapper follows the organization links of the identity provider")
    void theOrganizationMapperFollowsTheLinksOfTheIdentityProvider(TestInfo testInfo)
            throws Exception {
        realm = testInfo.getTestMethod().orElseThrow().getName().toLowerCase(Locale.ROOT);
        admin.createRealm(realm);
        admin.createIdentityProvider(realm, IDP_ALIAS, realm, idp.baseUrl());
        admin.createIdentityProvider(realm, "other-idp", realm, idp.baseUrl());

        // Organizations are disabled: only the realm mapper is offered.
        assertTrue(admin.offersMapperType(realm, IDP_ALIAS, GroupOIDCMapper.PROVIDER_ID));
        assertFalse(offersOrganizationMapper());

        // Enabled, but no organization is linked to the identity provider yet.
        admin.enableOrganizations(realm);
        String acmeId = admin.createOrganization(realm, "acme");
        assertFalse(offersOrganizationMapper());

        admin.linkIdentityProvider(realm, acmeId, IDP_ALIAS);
        admin.linkIdentityProvider(realm, admin.createOrganization(realm, "beta"), IDP_ALIAS);
        admin.linkIdentityProvider(realm, admin.createOrganization(realm, "gamma"), "other-idp");
        assertIterableEquals(
                List.of("acme", "beta"),
                admin.findMapperPropertyOptions(
                        realm, IDP_ALIAS, OrganizationGroupOIDCMapper.PROVIDER_ID, "organization"));

        // A mapper of the type keeps it offered, so the admin console can still open the mapper.
        admin.createOrganizationGroupMapper(realm, IDP_ALIAS, "groups", "groups", "acme", null);
        admin.setOrganizationsEnabled(realm, false);
        assertTrue(offersOrganizationMapper());
        // With no organization to list, a notice replaces the dropdown.
        assertIterableEquals(
                List.of("group_claim", "claim_group_prefix", "organization_notice"),
                admin.findMapperPropertyNames(
                        realm, IDP_ALIAS, OrganizationGroupOIDCMapper.PROVIDER_ID));
    }

    private boolean offersOrganizationMapper() throws Exception {
        return admin.offersMapperType(realm, IDP_ALIAS, OrganizationGroupOIDCMapper.PROVIDER_ID);
    }

    @Test
    @DisplayName("A user whom Keycloak did not add to the organization is added by the mapper")
    void aNonMemberIsAddedToTheOrganization(TestInfo testInfo) throws Exception {
        // With automatic membership off, Keycloak's first broker login does not add the user, as
        // also happens when the organization domains do not match the user's email.
        String organizationId =
                givenOrganizationRealm(testInfo, List.of("acme/admins"), "acme", null);
        admin.setAutoMembership(realm, organizationId, IDP_ALIAS, false);

        whenUserLogsIn();

        assertIterableEquals(List.of("admins"), userOrganizationGroupNames(organizationId));
    }

    /**
     * The use case the organization group mapper exists for: one identity provider serves several
     * organizations, with one mapper per organization. The claim group prefix sends each value to
     * its own organization, and each mapper only re-syncs the groups it marked: a group with the
     * same name in the other organization, and a group an administrator assigned, survive. A group
     * an administrator created in advance is joined from the claim, and left once it is no longer
     * claimed.
     */
    @Test
    @DisplayName("Mappers for several organizations each take the claim values under their prefix")
    void severalOrganizationsEachTakeTheirOwnClaimValues(TestInfo testInfo) throws Exception {
        realm = testInfo.getTestMethod().orElseThrow().getName().toLowerCase(Locale.ROOT);
        idp.registerClient(
                realm,
                USERNAME,
                List.of(
                        "/acme/admins",
                        "acme/billing",
                        "beta/admins",
                        "beta/eu/devs",
                        "gamma/admins",
                        "plain"));
        admin.createRealm(realm);
        admin.enableOrganizations(realm);
        admin.createIdentityProvider(realm, IDP_ALIAS, realm, idp.baseUrl());
        String acmeId = admin.createOrganization(realm, "acme");
        String betaId = admin.createOrganization(realm, "beta-org");
        admin.linkIdentityProvider(realm, acmeId, IDP_ALIAS);
        admin.linkIdentityProvider(realm, betaId, IDP_ALIAS);
        admin.createOrganizationGroup(realm, acmeId, "billing");
        // One mapper falls back to the organization alias, the other names its prefix, because the
        // claim calls that organization "beta" while its alias is "beta-org".
        admin.createOrganizationGroupMapper(
                realm, IDP_ALIAS, "acme-groups", "groups", "acme", null);
        admin.createOrganizationGroupMapper(
                realm, IDP_ALIAS, "beta-groups", "groups", "beta-org", "beta");
        admin.createPublicClient(realm, "test-client", BrokeredLogin.REDIRECT_URI);

        whenUserLogsIn();

        assertIterableEquals(List.of("admins", "billing"), userOrganizationGroupNames(acmeId));
        assertIterableEquals(List.of("admins", "eu-devs"), userOrganizationGroupNames(betaId));
        assertEquals(List.of(), userGroupPaths());

        // A membership no mapper manages, plus a change upstream: the user leaves admins and
        // billing in acme.
        admin.joinOrganizationGroup(realm, acmeId, USERNAME, "manually-assigned");
        idp.registerClient(realm, USERNAME, List.of("acme/devs", "beta/admins", "beta/eu/devs"));

        whenUserLogsIn();

        assertIterableEquals(
                List.of("devs", "manually-assigned"), userOrganizationGroupNames(acmeId));
        assertIterableEquals(List.of("admins", "eu-devs"), userOrganizationGroupNames(betaId));
    }
}
