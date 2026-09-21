# Database filename detection

ACS 1.2.1 downloads the server database at each scan. The server derives exact runtime filenames directly from enabled entries in its cheats_database.json, using the supported literal filename pattern format. No separate manual blacklist entry is required for those names.

A matching loaded module, running process or inventoried driver produces a DETECTED filename-policy finding. Matching is case-insensitive and compares the complete filename. A name match does not prove that the file contains cheat code; the activity label says Blacklist filename detected.

Broad family patterns, wildcard/substring patterns and descriptive rule titles are not treated as exact filenames. Disabled rules are excluded. Configuration files and downloaded archives are outside this runtime policy. The original rule scope still applies. An exact reviewed clean hash has priority over a filename blacklist.

Changing the database changes the feed revision. The next scan receives the update without an application rebuild. Existing reports are re-evaluated against current server policy when viewed; this does not mean the player ran the updated scanner.
