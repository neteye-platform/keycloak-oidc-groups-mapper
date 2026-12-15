package com.wuerthit.keycloak.broker.oidc.mappers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Unit tests for the claim group prefix handling and the settings of the organization destination.
 * The behaviour against real organizations lives in {@link GroupOIDCMapperIT}.
 */
class OrganizationGroupSyncTest {

    private static final String GROUP_CLAIM = GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY;
    private static final String PREFIX = GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY;
    private static final String ORGANIZATION =
            GroupOIDCMapperConstant.DESTINATION_ORGANIZATION_PROPERTY;
    private static final String OVERRIDE =
            GroupOIDCMapperConstant.OVERRIDE_BASE_GROUP_PATH_PROPERTY;

    @ParameterizedTest(name = "{0} under {1} is {2}")
    @CsvSource({
        "acme/admins,    acme,    admins",
        "/acme/admins,   acme,    admins",
        "acme/admins,    /acme/,  admins",
        "acme/eu/admins, acme,    eu/admins",
        "acme/eu/admins, acme/eu, admins",
    })
    void stripPrefixReturnsTheValueBelowThePrefix(String value, String prefix, String expected) {
        assertEquals(expected, OrganizationGroupSync.stripPrefix(value, prefix));
    }

    /** Whole segments only, case-sensitive, and nothing is left of a value equal to the prefix. */
    @ParameterizedTest(name = "{0} is not under {1}")
    @CsvSource({
        "acme2/admins, acme",
        "ACME/admins,  acme",
        "acme,         acme",
        "acme/,        acme",
        "admins,       acme",
        "acme/admins,  ''",
        "'',           acme",
    })
    void stripPrefixRejectsValuesNotBelowThePrefix(String value, String prefix) {
        assertNull(OrganizationGroupSync.stripPrefix(value, prefix));
    }

    @Test
    void groupNamesKeepOnlyValuesBelowThePrefixFlattenedAndDeduplicated() {
        assertEquals(
                List.of("admins", "eu-devs"),
                OrganizationGroupSync.groupNames(
                        List.of(
                                "acme/admins",
                                "/acme/admins",
                                "acme/eu/devs",
                                "other/admins",
                                "acme"),
                        "acme"));
    }

    @Test
    void claimGroupPrefixFallsBackToTheOrganizationAlias() {
        assertEquals(
                "acme", OrganizationGroupSync.claimGroupPrefix(Map.of(PREFIX, "/acme/"), "org"));
        assertEquals("org", OrganizationGroupSync.claimGroupPrefix(Map.of(PREFIX, " "), "org"));
        assertEquals("org", OrganizationGroupSync.claimGroupPrefix(Map.of(), "org"));
    }

    @Test
    void ignoredSettingsFlagOnlyTheFieldThatDoesNotApply() {
        assertEquals(1, GroupOIDCMapper.ignoredSettings(Map.of(PREFIX, "acme")).size());
        assertEquals(
                1,
                GroupOIDCMapper.ignoredSettings(Map.of(ORGANIZATION, "-", PREFIX, "acme")).size());
        assertEquals(
                1,
                GroupOIDCMapper.ignoredSettings(Map.of(ORGANIZATION, "acme", OVERRIDE, "/parent"))
                        .size());

        assertEquals(List.of(), GroupOIDCMapper.ignoredSettings(Map.of(OVERRIDE, "/parent")));
        assertEquals(
                List.of(),
                GroupOIDCMapper.ignoredSettings(Map.of(ORGANIZATION, "acme", PREFIX, "acme")));
    }

    /**
     * The admin console preselects the first option, so "-" must come first, and only once even
     * when an organization has that alias. Without organizations, only the realm fields show.
     */
    @Test
    void organizationFieldsAppearOnlyWithOrganizationsAndOfferTheRealmFirst() {
        List<ProviderConfigProperty> properties =
                GroupOIDCMapper.configProperties(List.of("-", "acme", "beta"));
        ProviderConfigProperty destination = properties.get(2);

        assertEquals(List.of(GROUP_CLAIM, OVERRIDE, ORGANIZATION, PREFIX), names(properties));
        assertEquals(ProviderConfigProperty.LIST_TYPE, destination.getType());
        assertEquals(List.of("-", "acme", "beta"), destination.getOptions());
        assertEquals("-", destination.getDefaultValue());

        assertEquals(
                List.of(GROUP_CLAIM, OVERRIDE), names(GroupOIDCMapper.configProperties(List.of())));
        assertEquals(
                List.of(GROUP_CLAIM, OVERRIDE),
                names(GroupOIDCMapper.configProperties(List.of("-"))));
    }

    /** Two mappers on one identity provider and organization can undo each other's removals. */
    @Test
    void sharedDestinationFlagsOnlyMappersOnTheSameProviderAndOrganization() {
        IdentityProviderMapperModel a = mapper("a", "idp1", "acme");
        IdentityProviderMapperModel c = mapper("c", "idp2", "acme");
        IdentityProviderMapperModel d = mapper("d", "idp1", "beta");
        IdentityProviderMapperModel e = mapper("e", "idp1", "-");
        List<IdentityProviderMapperModel> all =
                List.of(a, mapper("b", "idp1", "acme"), c, d, e, mapper("f", "idp1", "-"));

        assertEquals(
                "mapper(s) 'b' on the same identity provider also target organization 'acme'.",
                MapperConfigCheck.sharedDestination(a, all).split(" Only")[0]);
        assertNull(MapperConfigCheck.sharedDestination(c, all));
        assertNull(MapperConfigCheck.sharedDestination(d, all));
        assertNull(MapperConfigCheck.sharedDestination(e, all));
    }

    private static IdentityProviderMapperModel mapper(
            String name, String idp, String organization) {
        IdentityProviderMapperModel mapper = new IdentityProviderMapperModel();
        mapper.setId(name + "-id");
        mapper.setName(name);
        mapper.setIdentityProviderAlias(idp);
        mapper.setConfig(Map.of(ORGANIZATION, organization));
        return mapper;
    }

    private static List<String> names(List<ProviderConfigProperty> properties) {
        return properties.stream().map(ProviderConfigProperty::getName).toList();
    }
}
