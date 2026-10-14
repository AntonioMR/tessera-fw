# Zephyr module build entry point (see zephyr/module.yml).
# Applications live in app/ and are built with `west build ... app`.

zephyr_include_directories(include)

add_subdirectory(drivers)
add_subdirectory(lib)

# Shared test support (FFF globals, mocks). Only in test builds.
add_subdirectory_ifdef(CONFIG_ZTEST tests/common)
