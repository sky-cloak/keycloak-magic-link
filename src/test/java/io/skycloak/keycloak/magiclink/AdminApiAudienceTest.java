package io.skycloak.keycloak.magiclink;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.keycloak.representations.AccessToken;

class AdminApiAudienceTest {

    private static final String AUDIENCE = "https://kc.example.test/admin/realms/demo";

    private static AccessToken token(String scope, String... audience) {
        AccessToken token = new AccessToken();
        token.setScope(scope);
        for (String aud : audience) {
            token.addAudience(aud);
        }
        return token;
    }

    @Test
    void checkAppliesOnlyWhereTheServerHasIt() {
        assertFalse(AdminApiAudience.enforced(false, null));
        assertFalse(AdminApiAudience.enforced(false, true));
        assertTrue(AdminApiAudience.enforced(true, null));
        assertTrue(AdminApiAudience.enforced(true, true));
    }

    @Test
    void checkFollowsTheServerOptionBeingTurnedOff() {
        assertFalse(AdminApiAudience.enforced(true, false));
    }

    @Test
    void tokenWithScopeAndAudienceIsAccepted() {
        assertTrue(AdminApiAudience.satisfied(token("openid kc-admin-api", AUDIENCE), AUDIENCE));
    }

    @Test
    void tokenWithoutAudienceIsRefused() {
        assertFalse(AdminApiAudience.satisfied(token("openid kc-admin-api"), AUDIENCE));
    }

    @Test
    void tokenWithoutScopeIsRefused() {
        assertFalse(AdminApiAudience.satisfied(token("openid", AUDIENCE), AUDIENCE));
        assertFalse(AdminApiAudience.satisfied(token(null, AUDIENCE), AUDIENCE));
    }

    @Test
    void audienceOfAnotherRealmIsRefused() {
        assertFalse(AdminApiAudience.satisfied(
                token("openid kc-admin-api", "https://kc.example.test/admin/realms/other"), AUDIENCE));
    }

    @Test
    void missingTokenIsRefused() {
        assertFalse(AdminApiAudience.satisfied(null, AUDIENCE));
    }

    @Test
    void refusalIs401WithBearerChallengeAndNamesTheAudience() {
        assertEquals(401, MagicLinkResource.AUDIENCE_REFUSAL_STATUS.getStatusCode());
        assertEquals("Bearer error=\"invalid_token\"", MagicLinkResource.AUDIENCE_REFUSAL_CHALLENGE);
        String description = MagicLinkResource.audienceRefusalDescription(AUDIENCE);
        assertTrue(description.contains(AUDIENCE));
        assertTrue(description.contains(AdminApiAudience.SCOPE));
    }
}
