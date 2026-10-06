# Zephyr module build entry point (see zephyr/module.yml).
# Applications live in app/ and are built with `west build ... app`.

add_subdirectory(drivers)
add_subdirectory(lib)
