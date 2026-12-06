pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // JitPack-only dependency, scoped to that group so it cannot serve any other coordinate.
        maven {
            url = uri("https://jitpack.io")
            content { includeGroup("com.github.infomaniak") }
        }
    }
}

rootProject.name = "kypost for android"
include(":app")
