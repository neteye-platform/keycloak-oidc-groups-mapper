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
 * Unit tests for the claim group prefix handling and the settings of the organization group mapper.
 * The behaviour against real organizations lives in {@link GroupOIDCMapperIT}.
 */
class OrganizationGroupSyncTest {

    private static final String GROUP_CLAIM = GroupOIDCMapperConstant.GROUP_CLAIM_NAME_PROPERTY;
    private static final String PREFIX = GroupOIDCMapperConstant.CLAIM_GROUP_PREFIX_PROPERTY;
    private static final String ORGANIZATION = GroupOIDCMapperConstant.ORGANIZATION_PROPERTY;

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

    /**
     * The form reads from source to target, and the dropdown offers only organizations: without a
     * default, the admin console preselects the first one.
     */
    @Test
    void theFormGoesFromTheClaimToTheOrganization() {
        // Outside a form request there is no organization to list, so the notice comes last.
        assertEquals(
                List.of(
                        GROUP_CLAIM,
                        PREFIX,
                        OrganizationGroupOIDCMapper.ORGANIZATION_NOTICE_PROPERTY),
                names(new OrganizationGroupOIDCMapper().getConfigProperties()));

        ProviderConfigProperty organization =
                OrganizationGroupOIDCMapper.organizationProperty(List.of("acme", "beta"));
        assertEquals(ORGANIZATION, organization.getName());
        assertEquals(ProviderConfigProperty.LIST_TYPE, organization.getType());
        assertEquals(List.of("acme", "beta"), organization.getOptions());
        assertNull(organization.getDefaultValue());
        assertEquals(OrganizationGroupOIDCMapper.ORGANIZATION_HELP, organization.getHelpText());
    }

    /** With no organization to list, a notice with no input replaces the dropdown. */
    @Test
    void anEmptyDropdownBecomesANotice() {
        ProviderConfigProperty notice = OrganizationGroupOIDCMapper.organizationProperty(List.of());
        assertEquals(OrganizationGroupOIDCMapper.ORGANIZATION_NOTICE_PROPERTY, notice.getName());
        assertEquals(ProviderConfigProperty.URL_TYPE, notice.getType());
        assertEquals(OrganizationGroupOIDCMapper.NO_ORGANIZATION_HELP, notice.getHelpText());
    }

    /** Outside a mapper form request, the type stays compatible, as before. */
    @Test
    void outsideTheFormTheTypeKeepsItsCompatibleProviders() {
        assertEquals(
                List.of(AbstractGroupClaimMapper.COMPATIBLE_PROVIDERS),
                List.of(new OrganizationGroupOIDCMapper().getCompatibleProviders()));
    }

    @ParameterizedTest(name = "{0} is a form request of {1}")
    @CsvSource({
        "admin/realms/test/identity-provider/instances/corp/mapper-types, corp",
        "/admin/realms/test/identity-provider/instances/corp/mapper-types/, corp",
        "admin/realms/test/identity-provider/instances/corp/mappers, ",
        "admin/realms/test/identity-provider/instances/corp, ",
        "admin/serverinfo, ",
    })
    void theFormIdentityProviderComesFromTheMapperTypesPath(String path, String expected) {
        assertEquals(expected, OrganizationGroupOIDCMapper.formIdentityProviderAlias(path));
    }

    /** Two mappers on one identity provider and organization can undo each other's removals. */
    @Test
    void sharedDestinationFlagsOnlyMappersOnTheSameProviderAndOrganization() {
        IdentityProviderMapperModel a = mapper("a", "idp1", "acme");
        IdentityProviderMapperModel c = mapper("c", "idp2", "acme");
        IdentityProviderMapperModel d = mapper("d", "idp1", "beta");
        IdentityProviderMapperModel e = mapper("e", "idp1", "");
        List<IdentityProviderMapperModel> all =
                List.of(a, mapper("b", "idp1", "acme"), c, d, e, mapper("f", "idp1", ""));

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
