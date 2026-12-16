package com.wuerthit.keycloak.broker.oidc.mappers.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wuerthit.keycloak.broker.oidc.mappers.GroupOIDCMapper;
import com.wuerthit.keycloak.broker.oidc.mappers.OrganizationGroupOIDCMapper;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A thin wrapper over the Keycloak Admin REST API.
 *
 * <p>Deliberately plain HTTP rather than {@code keycloak-admin-client}: the test only needs a
 * handful of calls, and this keeps the RESTEasy stack out of the test classpath.
 */
public class KeycloakAdminApi {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpClient http = HttpClient.newHttpClient();
    private final String baseUrl;
    private final String username;
    private final String password;

    public KeycloakAdminApi(String baseUrl, String username, String password) {
        this.baseUrl = baseUrl;
        this.username = username;
        this.password = password;
    }

    private String accessToken() throws IOException, InterruptedException {
        String form =
                "grant_type=password&client_id=admin-cli"
                        + "&username="
                        + URLEncoder.encode(username, StandardCharsets.UTF_8)
                        + "&password="
                        + URLEncoder.encode(password, StandardCharsets.UTF_8);

        HttpResponse<String> response =
                http.send(
                        HttpRequest.newBuilder(
                                        URI.create(
                                                baseUrl
                                                        + "/realms/master/protocol/openid-connect/token"))
                                .header("Content-Type", "application/x-www-form-urlencoded")
                                .POST(HttpRequest.BodyPublishers.ofString(form))
                                .build(),
                        HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new IOException(
                    "Admin authentication failed: "
                            + response.statusCode()
                            + " "
                            + response.body());
        }
        return JSON.readTree(response.body()).get("access_token").asText();
    }

    private HttpResponse<String> send(String method, String path, Object body)
            throws IOException, InterruptedException {

        HttpRequest.BodyPublisher payload =
                body == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body));

        return http.send(
                HttpRequest.newBuilder(URI.create(baseUrl + path))
                        .header("Authorization", "Bearer " + accessToken())
                        .header("Content-Type", "application/json")
                        .method(method, payload)
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode post(String path, Object body) throws IOException, InterruptedException {
        HttpResponse<String> response = send("POST", path, body);
        if (response.statusCode() / 100 != 2) {
            throw new IOException(
                    "POST " + path + " failed: " + response.statusCode() + " " + response.body());
        }
        return response.body().isEmpty() ? JSON.nullNode() : JSON.readTree(response.body());
    }

    /** Creation calls return no body: the new id is the last segment of the Location header. */
    private String postForId(String path, Object body) throws IOException, InterruptedException {
        HttpResponse<String> response = send("POST", path, body);
        if (response.statusCode() / 100 != 2) {
            throw new IOException(
                    "POST " + path + " failed: " + response.statusCode() + " " + response.body());
        }
        String location =
                response.headers()
                        .firstValue("Location")
                        .orElseThrow(() ->
                                new IOException("POST " + path + " returned no Location header"));
        return location.substring(location.lastIndexOf('/') + 1);
    }

    private JsonNode get(String path) throws IOException, InterruptedException {
        HttpResponse<String> response = send("GET", path, null);
        if (response.statusCode() != 200) {
            throw new IOException(
                    "GET " + path + " failed: " + response.statusCode() + " " + response.body());
        }
        return JSON.readTree(response.body());
    }

    public void createRealm(String realm) throws IOException, InterruptedException {
        post("/admin/realms", Map.of("realm", realm, "enabled", true));
    }

    public void deleteRealm(String realm) throws IOException, InterruptedException {
        send("DELETE", "/admin/realms/" + realm, null);
    }

    /** Creates the brokered identity provider pointing at the mock. */
    public void createIdentityProvider(
            String realm, String alias, String clientId, String idpBaseUrl)
            throws IOException, InterruptedException {

        // More than ten entries, so Map.of is not an option here.
        Map<String, String> config = new LinkedHashMap<>();
        config.put("clientId", clientId);
        config.put("clientSecret", "fake_secret");
        config.put("clientAuthMethod", "client_secret_post");
        config.put("issuer", idpBaseUrl);
        config.put("authorizationUrl", idpBaseUrl + "/authorize");
        config.put("tokenUrl", idpBaseUrl + "/token");
        config.put("jwksUrl", idpBaseUrl + "/jwks");
        config.put("userInfoUrl", idpBaseUrl + "/userinfo");
        config.put("useJwksUrl", "true");
        config.put("validateSignature", "true");
        config.put("syncMode", "FORCE");

        Map<String, Object> idp = new LinkedHashMap<>();
        idp.put("alias", alias);
        idp.put("providerId", "oidc");
        idp.put("enabled", true);
        // Skip the "Review Profile" screen so the redirect chain never stops on
        // an interactive page.
        idp.put("firstBrokerLoginFlowAlias", "");
        idp.put("config", config);

        post("/admin/realms/" + realm + "/identity-provider/instances", idp);
    }

    /**
     * Attaches the realm group mapper to the identity provider.
     *
     * @param overrideGroupPath the {@code override_group_path} config, or {@code null} to leave it
     *     unset so the mapper falls back to the IdP alias
     */
    public void createGroupMapper(
            String realm, String alias, String groupClaim, String overrideGroupPath)
            throws IOException, InterruptedException {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("group_claim", groupClaim);
        if (overrideGroupPath != null) {
            config.put("override_group_path", overrideGroupPath);
        }
        createMapper(realm, alias, GroupOIDCMapper.PROVIDER_ID, "groups", config);
    }

    /**
     * Attaches an organization group mapper to the identity provider. The name must be unique on
     * the identity provider, so several mappers need different names.
     *
     * @param claimGroupPrefix the {@code claim_group_prefix} config, or {@code null} to leave it
     *     unset so the mapper falls back to the organization alias
     */
    public void createOrganizationGroupMapper(
            String realm,
            String alias,
            String mapperName,
            String groupClaim,
            String organizationAlias,
            String claimGroupPrefix)
            throws IOException, InterruptedException {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("group_claim", groupClaim);
        config.put("organization", organizationAlias);
        if (claimGroupPrefix != null) {
            config.put("claim_group_prefix", claimGroupPrefix);
        }
        createMapper(realm, alias, OrganizationGroupOIDCMapper.PROVIDER_ID, mapperName, config);
    }

    private void createMapper(
            String realm,
            String alias,
            String mapperType,
            String mapperName,
            Map<String, String> settings)
            throws IOException, InterruptedException {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("syncMode", "INHERIT");
        config.putAll(settings);

        Map<String, Object> mapper = new LinkedHashMap<>();
        mapper.put("name", mapperName);
        mapper.put("identityProviderAlias", alias);
        mapper.put("identityProviderMapper", mapperType);
        mapper.put("config", config);

        post(
                "/admin/realms/" + realm + "/identity-provider/instances/" + alias + "/mappers",
                mapper);
    }

    /** Creates the public client the test uses to trigger a login. */
    public void createPublicClient(String realm, String clientId, String redirectUri)
            throws IOException, InterruptedException {

        Map<String, Object> client = new LinkedHashMap<>();
        client.put("clientId", clientId);
        client.put("enabled", true);
        client.put("publicClient", true);
        client.put("standardFlowEnabled", true);
        client.put("redirectUris", List.of(redirectUri));
        client.put("webOrigins", List.of("*"));

        post("/admin/realms/" + realm + "/clients", client);
    }

    public String findUserId(String realm, String username)
            throws IOException, InterruptedException {
        JsonNode users =
                get(
                        "/admin/realms/"
                                + realm
                                + "/users?exact=true&username="
                                + URLEncoder.encode(username, StandardCharsets.UTF_8));
        return users.isEmpty() ? null : users.get(0).get("id").asText();
    }

    /** The full paths of the groups the user belongs to, e.g. {@code /parent-group/group1}. */
    public List<String> findUserGroupPaths(String realm, String username)
            throws IOException, InterruptedException {
        String userId = findUserId(realm, username);
        if (userId == null) {
            throw new IOException("No user named " + username + " in realm " + realm);
        }

        List<String> paths = new ArrayList<>();
        get("/admin/realms/" + realm + "/users/" + userId + "/groups")
                .forEach(group -> paths.add(group.get("path").asText()));
        return paths;
    }

    /** Turns on the organizations feature of the realm. */
    public void enableOrganizations(String realm) throws IOException, InterruptedException {
        setOrganizationsEnabled(realm, true);
    }

    public void setOrganizationsEnabled(String realm, boolean enabled)
            throws IOException, InterruptedException {
        HttpResponse<String> response =
                send(
                        "PUT",
                        "/admin/realms/" + realm,
                        Map.of("realm", realm, "organizationsEnabled", enabled));
        if (response.statusCode() / 100 != 2) {
            throw new IOException(
                    "Setting organizationsEnabled failed: "
                            + response.statusCode()
                            + " "
                            + response.body());
        }
    }

    /** Creates an organization and returns its id. */
    public String createOrganization(String realm, String alias)
            throws IOException, InterruptedException {
        return postForId(
                "/admin/realms/" + realm + "/organizations",
                Map.of("name", alias, "alias", alias, "enabled", true));
    }

    /** Links the identity provider to the organization. */
    public void linkIdentityProvider(String realm, String organizationId, String idpAlias)
            throws IOException, InterruptedException {
        // The endpoint takes the bare alias as a JSON string.
        post(
                "/admin/realms/"
                        + realm
                        + "/organizations/"
                        + organizationId
                        + "/identity-providers",
                idpAlias);
    }

    /**
     * Turns automatic membership on or off on the link between the identity provider and the
     * organization. With it on, Keycloak makes the user a member at their first login.
     */
    public void setAutoMembership(
            String realm, String organizationId, String idpAlias, boolean autoMembership)
            throws IOException, InterruptedException {
        HttpResponse<String> response =
                send(
                        "PUT",
                        "/admin/realms/"
                                + realm
                                + "/organizations/"
                                + organizationId
                                + "/identity-providers/"
                                + idpAlias,
                        Map.of(
                                "organizationId",
                                organizationId,
                                "autoMembership",
                                autoMembership,
                                "membershipType",
                                "UNMANAGED"));
        if (response.statusCode() / 100 != 2) {
            throw new IOException(
                    "Updating the organization link failed: "
                            + response.statusCode()
                            + " "
                            + response.body());
        }
    }

    /** The names of the organization groups the user belongs to. */
    public List<String> findOrganizationGroupNames(
            String realm, String organizationId, String username)
            throws IOException, InterruptedException {
        List<String> names = new ArrayList<>();
        get("/admin/realms/"
                        + realm
                        + "/organizations/"
                        + organizationId
                        + "/members/"
                        + findUserId(realm, username)
                        + "/groups")
                .forEach(group -> names.add(group.get("name").asText()));
        return names;
    }

    /** Creates a top-level organization group and puts the user in it. */
    /** Creates a top-level organization group, as an administrator would, and returns its id. */
    public String createOrganizationGroup(String realm, String organizationId, String groupName)
            throws IOException, InterruptedException {
        return postForId(organizationGroupsPath(realm, organizationId), Map.of("name", groupName));
    }

    private static String organizationGroupsPath(String realm, String organizationId) {
        return "/admin/realms/" + realm + "/organizations/" + organizationId + "/groups";
    }

    public void joinOrganizationGroup(
            String realm, String organizationId, String username, String groupName)
            throws IOException, InterruptedException {
        String groupsPath = organizationGroupsPath(realm, organizationId);
        String groupId = createOrganizationGroup(realm, organizationId, groupName);
        HttpResponse<String> response =
                send(
                        "PUT",
                        groupsPath + "/" + groupId + "/members/" + findUserId(realm, username),
                        null);
        if (response.statusCode() / 100 != 2) {
            throw new IOException(
                    "Joining organization group "
                            + groupName
                            + " failed: "
                            + response.statusCode()
                            + " "
                            + response.body());
        }
    }

    /**
     * The options the admin console offers for a property of a mapper type, read from the same
     * endpoint the mapper form uses.
     */
    public List<String> findMapperPropertyOptions(
            String realm, String idpAlias, String mapperType, String property)
            throws IOException, InterruptedException {
        List<String> options = new ArrayList<>();
        for (JsonNode candidate : mapperTypeProperties(realm, idpAlias, mapperType)) {
            if (property.equals(candidate.get("name").asText())) {
                candidate.path("options").forEach(option -> options.add(option.asText()));
                return options;
            }
        }
        throw new IOException("Mapper type " + mapperType + " has no property " + property);
    }

    /** The names of the fields the admin console shows for a mapper type, in order. */
    public List<String> findMapperPropertyNames(String realm, String idpAlias, String mapperType)
            throws IOException, InterruptedException {
        List<String> names = new ArrayList<>();
        mapperTypeProperties(realm, idpAlias, mapperType)
                .forEach(property -> names.add(property.get("name").asText()));
        return names;
    }

    /** Whether the "Add mapper" list of the identity provider offers {@code mapperType}. */
    public boolean offersMapperType(String realm, String idpAlias, String mapperType)
            throws IOException, InterruptedException {
        return mapperTypes(realm, idpAlias).has(mapperType);
    }

    private JsonNode mapperTypeProperties(String realm, String idpAlias, String mapperType)
            throws IOException, InterruptedException {
        return mapperTypes(realm, idpAlias).get(mapperType).get("properties");
    }

    private JsonNode mapperTypes(String realm, String idpAlias)
            throws IOException, InterruptedException {
        return get(
                "/admin/realms/"
                        + realm
                        + "/identity-provider/instances/"
                        + idpAlias
                        + "/mapper-types");
    }

    /** Puts the user in a group by path, used to set up state a login should not touch. */
    public void joinGroupByPath(String realm, String username, String groupPath)
            throws IOException, InterruptedException {

        String userId = findUserId(realm, username);
        String groupId = null;
        for (JsonNode group :
                get("/admin/realms/" + realm + "/groups?populateHierarchy=false&max=1000")) {
            if (group.get("path").asText().equals(groupPath)) {
                groupId = group.get("id").asText();
                break;
            }
        }
        if (groupId == null) {
            groupId =
                    postForId(
                            "/admin/realms/" + realm + "/groups",
                            Map.of("name", groupPath.substring(groupPath.lastIndexOf('/') + 1)));
        }
        send("PUT", "/admin/realms/" + realm + "/users/" + userId + "/groups/" + groupId, null);
    }
}
