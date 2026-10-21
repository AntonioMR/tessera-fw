cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_app)

target_sources(app PRIVATE
  src/application_channels.c
  src/application_module.c
  src/application_platform.c
  src/application_state_machine.c
  src/main.c
)
