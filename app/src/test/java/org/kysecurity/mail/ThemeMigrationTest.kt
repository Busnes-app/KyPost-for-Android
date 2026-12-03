package org.kysecurity.mail

import org.junit.Assert.assertEquals
import org.junit.Test

/** Saved theme values from before the six pairs, and the new two-key form. */
class ThemeMigrationTest {

    private val isKrotri = BuildConfig.BRAND_PROFILE == "krotri"
    private fun pair(id: String) = THEME_PAIRS.single { it.id == id }
    private fun choice(id: String, mode: ThemeMode) = ThemeChoice(pair(id), mode)

    @Test
    fun nothingSavedIsDefaultFollowingTheSystem() {
        assertEquals(DEFAULT_THEME_CHOICE, resolveThemeChoice(null, null))
    }

    @Test
    fun theOldFollowSystemIsDefaultFollowingTheSystem() {
        assertEquals(DEFAULT_THEME_CHOICE, resolveThemeChoice("Follow system", null))
    }

    @Test
    fun anOldBrandDefaultHalfKeepsItsHalfForced() {
        if (isKrotri) {
            assertEquals(choice("heather-pair", ThemeMode.LIGHT), resolveThemeChoice("Heather Light", null))
            assertEquals(choice("heather-pair", ThemeMode.DARK), resolveThemeChoice("Heather Dark", null))
            assertEquals(DEFAULT_THEME_CHOICE, resolveThemeChoice("Busnes Dark", null))
        } else {
            assertEquals(choice("busnes-pair", ThemeMode.LIGHT), resolveThemeChoice("Busnes Light", null))
            assertEquals(choice("busnes-pair", ThemeMode.DARK), resolveThemeChoice("Busnes Dark", null))
            assertEquals(DEFAULT_THEME_CHOICE, resolveThemeChoice("Heather Dark", null))
        }
    }

    @Test
    fun anOldSurvivingHalfKeepsItsPairAndHalf() {
        assertEquals(choice("matter-pair", ThemeMode.LIGHT), resolveThemeChoice("Light Matter", null))
        assertEquals(choice("matter-pair", ThemeMode.DARK), resolveThemeChoice("Dark Matter", null))
        assertEquals(choice("forest-pair", ThemeMode.DARK), resolveThemeChoice("Forest", null))
        assertEquals(choice("nord-pair", ThemeMode.LIGHT), resolveThemeChoice("Paper Clean", null))
        assertEquals(choice("nord-pair", ThemeMode.DARK), resolveThemeChoice("Nord", null))
    }

    @Test
    fun everyRemovedPaletteResetsToDefaultFollowingTheSystem() {
        listOf(
            "Tropics", "Tropic Night", "Coffee", "Cyber Punk", "Neon Purple", "Space", "Sky", "Sun",
            "White Cliffs", "Ocean", "Polished Ky", "Patina Ky", "ocean-pair", "ky-pair", "Retired Theme", "",
        ).forEach { assertEquals(it, DEFAULT_THEME_CHOICE, resolveThemeChoice(it, null)) }
    }

    @Test
    fun aLegacyNameIgnoresAStrayModeKey() {
        assertEquals(choice("matter-pair", ThemeMode.DARK), resolveThemeChoice("Dark Matter", "light"))
        assertEquals(DEFAULT_THEME_CHOICE, resolveThemeChoice("Coffee", "dark"))
    }

    @Test
    fun aSavedPairReadsItsMode() {
        assertEquals(choice("nord-pair", ThemeMode.DARK), resolveThemeChoice("nord-pair", "dark"))
        assertEquals(choice("nord-pair", ThemeMode.LIGHT), resolveThemeChoice("nord-pair", "light"))
        assertEquals(choice("nord-pair", ThemeMode.SYSTEM), resolveThemeChoice("nord-pair", "system"))
    }

    @Test
    fun aSavedPairWithAMissingOrUnknownModeFollowsTheSystem() {
        assertEquals(choice("damson-pair", ThemeMode.SYSTEM), resolveThemeChoice("damson-pair", null))
        assertEquals(choice("damson-pair", ThemeMode.SYSTEM), resolveThemeChoice("damson-pair", "sepia"))
    }

    @Test
    fun everyChoiceRoundTripsThroughItsStoredValues() {
        THEME_PAIRS.forEach { pair ->
            ThemeMode.values().forEach { mode ->
                val chosen = ThemeChoice(pair, mode)
                assertEquals(chosen, resolveThemeChoice(chosen.pair.id, chosen.mode.storageValue))
            }
        }
    }
}
