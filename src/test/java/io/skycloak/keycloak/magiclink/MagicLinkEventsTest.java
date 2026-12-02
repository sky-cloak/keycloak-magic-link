package io.skycloak.keycloak.magiclink;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class MagicLinkEventsTest {

    @Test
    void storesWhenRealmUsesDefaultsAndServerNoLongerSavesTheType() {
        assertTrue(MagicLinkEvents.shouldStoreDirectly(true, false, false));
    }

    @Test
    void leavesItToKeycloakWhenTheTypeIsSavedByDefault() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(true, false, true));
    }

    @Test
    void respectsAnExplicitSavedTypesList() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(true, true, false));
    }

    @Test
    void storesNothingWhenUserEventsAreOff() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(false, false, false));
    }
}
