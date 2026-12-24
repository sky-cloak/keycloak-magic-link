package io.skycloak.keycloak.magiclink;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.keycloak.events.EventType;

class MagicLinkEventsTest {

    private static final boolean EVENTS_ON = true;
    private static final boolean EVENTS_OFF = false;
    private static final boolean DEFAULT_TYPES = false;
    private static final boolean EXPLICIT_TYPES = true;
    private static final boolean SAVED_BY_DEFAULT = true;
    private static final boolean NOT_SAVED_BY_DEFAULT = false;

    @Test
    void storesWhenRealmUsesDefaultsAndServerNoLongerSavesTheType() {
        assertTrue(MagicLinkEvents.shouldStoreDirectly(EVENTS_ON, DEFAULT_TYPES, NOT_SAVED_BY_DEFAULT));
    }

    @Test
    void leavesItToKeycloakWhenTheTypeIsSavedByDefault() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(EVENTS_ON, DEFAULT_TYPES, SAVED_BY_DEFAULT));
    }

    @Test
    void respectsAnExplicitSavedTypesList() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(EVENTS_ON, EXPLICIT_TYPES, NOT_SAVED_BY_DEFAULT));
    }

    @Test
    void storesNothingWhenUserEventsAreOff() {
        assertFalse(MagicLinkEvents.shouldStoreDirectly(EVENTS_OFF, DEFAULT_TYPES, NOT_SAVED_BY_DEFAULT));
    }

    @Test
    void storesExactlyWhenTheCompiledKeycloakNoLongerSavesActionTokenEvents() {
        boolean saved = EventType.EXECUTE_ACTION_TOKEN.isSaveByDefault();
        assertEquals(!saved, MagicLinkEvents.shouldStoreDirectly(EVENTS_ON, DEFAULT_TYPES, saved));
    }
}
