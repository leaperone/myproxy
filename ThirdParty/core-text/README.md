# core-text 21.0.0

This is the Cargo registry source for [core-text 21.0.0](https://crates.io/crates/core-text/21.0.0) with the [upstream descriptor ownership fix](https://github.com/servo/core-foundation-rs/commit/6f844cf1a1a18e25b70fcdf1bcdc458555bd2eff) backported in `src/font_collection.rs`. The downloaded crate has SHA-256 `a593227b66cbd4007b2a050dfdd9e1d1318311409c8d600dc82ba1b15ca9c130`.

Core Text returns a retained array. Retaining it again leaks a descriptor array per successful lookup. The fix shipped in version 22, which changes the public Core Graphics types used by GPUI and zed-font-kit. Remove this copy and the Cargo patch once the dependency graph supports the fixed release. Keep the applicable license in the app bundle.

To verify on macOS, repeat `font_collection::create_for_family("Helvetica").unwrap().get_descriptors()` in a standalone executable. Drop both the collection and the descriptors each iteration and check the descriptor count. Run the executable under `leaks --atExit` and check for allocations from `CTFontCollectionCreateMatchingFontDescriptors`.
