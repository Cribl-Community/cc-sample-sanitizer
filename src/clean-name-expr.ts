// Leaf module (imports nothing): shared by sample-library and extraction-complexity so the
// sanitizer graph does not reach extraction-complexity through sample-library.
export const CLEAN_NAME_RENAME_EXPR = "(/^[0-9]/.test(name) ? '_' : '') + name.replace(/[^A-Za-z0-9_$]/g, '_')";
