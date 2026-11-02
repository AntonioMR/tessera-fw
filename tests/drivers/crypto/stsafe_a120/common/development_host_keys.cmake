# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Development host keys of the STSAFE-A120 (keys/dev/stsafe_a120_host_keys.txt: public, for
# development units only), as a C initializer for the images that run on a development unit.
#
# Besides comment lines starting with '#', the file holds 64 hexadecimal digits on one line: the
# host MAC key, then the host cipher key, AES-128. The generated header
# <stsafe_a120_development_host_keys.h> defines STSAFE_A120_DEVELOPMENT_HOST_KEYS. The build is
# configured again when the file changes.

set(development_host_keys_file
  ${CMAKE_CURRENT_LIST_DIR}/../../../../../keys/dev/stsafe_a120_host_keys.txt)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${development_host_keys_file})

file(STRINGS ${development_host_keys_file} development_host_keys_lines REGEX "^[^#]")
list(LENGTH development_host_keys_lines development_host_keys_line_count)
if(NOT development_host_keys_line_count EQUAL 1)
  message(FATAL_ERROR "${development_host_keys_file}: one line of 64 hexadecimal digits expected")
endif()
string(TOLOWER "${development_host_keys_lines}" development_host_keys_hex)
if(NOT development_host_keys_hex MATCHES "^[0-9a-f]+$")
  message(FATAL_ERROR "${development_host_keys_file}: hexadecimal digits only")
endif()
string(LENGTH "${development_host_keys_hex}" development_host_keys_hex_length)
if(NOT development_host_keys_hex_length EQUAL 64)
  message(FATAL_ERROR "${development_host_keys_file}: 32 bytes (64 digits) expected")
endif()

string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1, " development_host_keys_initializer
  "${development_host_keys_hex}")
string(STRIP "${development_host_keys_initializer}" development_host_keys_initializer)

set(development_host_keys_directory ${CMAKE_CURRENT_BINARY_DIR}/development_host_keys)
file(WRITE ${development_host_keys_directory}/stsafe_a120_development_host_keys.h
  "/* Generated from keys/dev/stsafe_a120_host_keys.txt: development host keys, public. */\n"
  "#define STSAFE_A120_DEVELOPMENT_HOST_KEYS {${development_host_keys_initializer}}\n")
target_include_directories(app PRIVATE ${development_host_keys_directory})
