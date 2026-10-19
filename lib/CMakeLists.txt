# Internal libraries. Add one add_subdirectory_ifdef() per library.

add_subdirectory_ifdef(CONFIG_TESSERA_MODULE_RUNTIME platform/module_runtime)
add_subdirectory_ifdef(CONFIG_TESSERA_VERSION platform/version)
