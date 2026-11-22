/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the password keyboard service: the password area and the records of the slots.
 *
 * The expected bytes follow the layout of password_slot.h, computed by hand: "Contraseña-1" is 12
 * characters in 13 bytes (ñ is C3 B1), and its first 9 characters, "Contraseñ", are 10 bytes.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/password.h>

#include "password_slot.h"

/* Byte that fills the outputs before a call, to see what the call writes. */
#define PASSWORD_TEST_FILL 0xa5U

/* "Contraseña-1": 12 characters, 13 bytes. */
static const uint8_t password_test_password[] = {
	0x43, 0x6f, 0x6e, 0x74, 0x72, 0x61, 0x73, 0x65, 0xc3, 0xb1, 0x61, 0x2d, 0x31,
};

/* Header of its record for Spanish (Spain), 3 characters left out and Enter: flags, size,
 * characters, left out, prefix, layout, reserved.
 */
static const uint8_t password_test_header[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
	0x03, 0x0d, 0x0c, 0x03, 0x0a, 0x00, 0x00, 0x00,
};

/* Record built by the code under test. */
static uint8_t password_test_record[PASSWORD_SLOT_RECORD_SIZE];

/**
 * @brief Fill the record with PASSWORD_TEST_FILL.
 *
 * @param fixture Not used.
 */
static void password_test_before(void *fixture)
{
	ARG_UNUSED(fixture);
	memset(password_test_record, PASSWORD_TEST_FILL, sizeof(password_test_record));
}

/**
 * @brief Check that the record is still filled with PASSWORD_TEST_FILL.
 */
static void password_test_assert_record_unchanged(void)
{
	for (size_t index = 0U; index < sizeof(password_test_record); index++) {
		zassert_equal(password_test_record[index], PASSWORD_TEST_FILL, "byte %zu", index);
	}
}

/**
 * @brief Encode a C string for a layout.
 *
 * @param layout Keyboard layout.
 * @param password Password, a C string in UTF-8.
 * @param omitted_count Characters left out without the trusted phone.
 * @param enter Enter after the complete password.
 * @param[out] error_position Position of the character that fails, or NULL.
 *
 * @return Result of password_slot_encode_record().
 */
static int password_test_encode_for(enum password_layout layout, const char *password,
				    uint8_t omitted_count, bool enter, size_t *error_position)
{
	return password_slot_encode_record((const uint8_t *)password, strlen(password),
					   (struct password_slot_settings){
						   .layout = layout,
						   .omitted_count = omitted_count,
						   .enter = enter,
					   },
					   password_test_record, error_position);
}

/**
 * @brief Encode a C string for Spanish (Spain).
 *
 * @param password Password, a C string in UTF-8.
 * @param omitted_count Characters left out without the trusted phone.
 * @param enter Enter after the complete password.
 * @param[out] error_position Position of the character that fails, or NULL.
 *
 * @return Result of password_slot_encode_record().
 */
static int password_test_encode(const char *password, uint8_t omitted_count, bool enter,
				size_t *error_position)
{
	return password_test_encode_for(PASSWORD_LAYOUT_SPANISH_SPAIN, password, omitted_count,
					enter, error_position);
}

/**
 * @brief Fill a buffer with copies of a character.
 *
 * @param[out] buffer Buffer, large enough.
 * @param count Number of copies.
 * @param character Character, a C string in UTF-8.
 *
 * @return Number of bytes written.
 */
static size_t password_test_repeat(uint8_t *buffer, size_t count, const char *character)
{
	size_t size = strlen(character);

	for (size_t index = 0U; index < count; index++) {
		memcpy(&buffer[index * size], character, size);
	}
	return count * size;
}

ZTEST_SUITE(password_slot, NULL, NULL, password_test_before, NULL, NULL);

/** @verifies FR-15 */
ZTEST(password_slot, test_area_holds_four_records)
{
	zassert_equal(PASSWORD_SLOT_COUNT, 4U);
	zassert_equal(PASSWORD_SLOT_RECORD_SIZE, 136U);
	zassert_equal(PASSWORD_SLOT_RECORD_OFFSET(0), 8U);
	zassert_equal(PASSWORD_SLOT_RECORD_OFFSET(1), 144U);
	zassert_equal(PASSWORD_SLOT_RECORD_OFFSET(2), 280U);
	zassert_equal(PASSWORD_SLOT_RECORD_OFFSET(3), 416U);
	zassert_equal(PASSWORD_SLOT_PASSWORD_OFFSET(3), 424U);
	zassert_equal(PASSWORD_SLOT_RECORD_OFFSET(PASSWORD_SLOT_COUNT), 552U);
	zassert_true(PASSWORD_SLOT_RECORD_OFFSET(PASSWORD_SLOT_COUNT) <= PASSWORD_SLOT_AREA_SIZE);
}

ZTEST(password_slot, test_area_header_holds_the_format_version)
{
	static const uint8_t zeros[PASSWORD_SLOT_AREA_HEADER_SIZE] = {0};
	uint8_t header[PASSWORD_SLOT_AREA_HEADER_SIZE];

	/* A zone of zeros is an area of this format. */
	zassert_ok(password_slot_check_area_header(zeros));

	memset(header, PASSWORD_TEST_FILL, sizeof(header));
	zassert_ok(password_slot_encode_area_header(header));
	zassert_mem_equal(header, zeros, sizeof(header));
}

ZTEST(password_slot, test_area_header_refuses_another_format)
{
	static const uint8_t headers[][PASSWORD_SLOT_AREA_HEADER_SIZE] = {
		{0x01},                                           /* Unknown version. */
		{0x00, 0x01},                                     /* Reserved byte. */
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}, /* Reserved byte. */
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, /* Erased to ones. */
	};

	ARRAY_FOR_EACH(headers, index) {
		zassert_equal(password_slot_check_area_header(headers[index]), -EBADMSG,
			      "header %zu", index);
	}

	zassert_equal(password_slot_check_area_header(NULL), -EINVAL);
	zassert_equal(password_slot_encode_area_header(NULL), -EINVAL);
}

/** @verifies FR-15 */
ZTEST(password_slot, test_record_holds_the_password_and_its_settings)
{
	size_t error_position = SIZE_MAX;

	zassert_ok(password_test_encode("Contraseña-1", 3U, true, &error_position));
	zassert_mem_equal(password_test_record, password_test_header,
			  PASSWORD_SLOT_RECORD_HEADER_SIZE);
	zassert_mem_equal(&password_test_record[PASSWORD_SLOT_RECORD_HEADER_SIZE],
			  password_test_password, sizeof(password_test_password));
	for (size_t index = PASSWORD_SLOT_RECORD_HEADER_SIZE + sizeof(password_test_password);
	     index < PASSWORD_SLOT_RECORD_SIZE; index++) {
		zassert_equal(password_test_record[index], 0U, "byte %zu", index);
	}
	zassert_equal(error_position, SIZE_MAX);
}

/** @verifies FR-15 */
ZTEST(password_slot, test_record_prefix_ends_on_a_character)
{
	static const struct {
		enum password_layout layout;
		const char *password;
		uint8_t omitted_count;
		bool enter;
		uint8_t header[6];
	} vectors[] = {
		/* Nothing left out: the prefix is the whole password. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "abc",
		 0U,
		 false,
		 {0x01, 0x03, 0x03, 0x00, 0x03, 0x00}},
		/* The two characters left out start with a two-byte one. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "aña",
		 2U,
		 false,
		 {0x01, 0x04, 0x03, 0x02, 0x01, 0x00}},
		/* The prefix ends after a two-byte character. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN,
		 "ñab",
		 2U,
		 true,
		 {0x03, 0x04, 0x03, 0x02, 0x02, 0x00}},
		/* English (United States): layout 1, and ~ is typed. */
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES,
		 "Pa~ss",
		 1U,
		 false,
		 {0x01, 0x05, 0x05, 0x01, 0x04, 0x01}},
	};

	ARRAY_FOR_EACH(vectors, index) {
		zassert_ok(password_test_encode_for(vectors[index].layout, vectors[index].password,
						    vectors[index].omitted_count,
						    vectors[index].enter, NULL),
			   "vector %zu", index);
		zassert_mem_equal(password_test_record, vectors[index].header,
				  sizeof(vectors[index].header), "vector %zu", index);
	}
}

/** @verifies FR-15 */
ZTEST(password_slot, test_record_size_limits)
{
	static const uint8_t longest_header[] = {0x01, 0x80, 0x40, 0x01, 0x7e};
	const struct password_slot_settings one_left_out = {.omitted_count = 1U};
	uint8_t password[PASSWORD_SLOT_PASSWORD_SIZE_MAX + 2U];
	size_t size;

	/* 64 characters of two bytes: 128 bytes, one left out, a prefix of 126 bytes. */
	size = password_test_repeat(password, PASSWORD_CHARACTERS_MAX, "ñ");
	zassert_ok(password_slot_encode_record(password, size, one_left_out, password_test_record,
					       NULL));
	zassert_mem_equal(password_test_record, longest_header, sizeof(longest_header));

	/* 65 characters of one byte. */
	memset(password_test_record, PASSWORD_TEST_FILL, sizeof(password_test_record));
	size = password_test_repeat(password, PASSWORD_CHARACTERS_MAX + 1U, "a");
	zassert_equal(password_slot_encode_record(password, size, one_left_out,
						  password_test_record, NULL),
		      -EMSGSIZE);
	password_test_assert_record_unchanged();

	/* 129 bytes. */
	size = password_test_repeat(password, PASSWORD_CHARACTERS_MAX, "ñ");
	password[size] = 'a';
	zassert_equal(password_slot_encode_record(password, size + 1U, one_left_out,
						  password_test_record, NULL),
		      -EMSGSIZE);
	password_test_assert_record_unchanged();
}

/** @verifies FR-15 */
ZTEST(password_slot, test_record_refuses_an_invalid_password)
{
	static const struct {
		enum password_layout layout;
		const char *password;
		uint8_t omitted_count;
		int result;
		size_t error_position;
	} vectors[] = {
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "", 0U, -ENODATA, SIZE_MAX},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "Pa~ss", 0U, -ENOTSUP, 2U},
		{PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "Contraseña", 1U, -ENOTSUP, 8U},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "ab\xc3", 0U, -EILSEQ, 2U},
		/* As many characters left out as the password has. */
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "abc", 3U, -ERANGE, SIZE_MAX},
		{PASSWORD_LAYOUT_SPANISH_SPAIN, "abc", 255U, -ERANGE, SIZE_MAX},
	};

	ARRAY_FOR_EACH(vectors, index) {
		size_t error_position = SIZE_MAX;

		zassert_equal(password_test_encode_for(
				      vectors[index].layout, vectors[index].password,
				      vectors[index].omitted_count, false, &error_position),
			      vectors[index].result, "vector %zu", index);
		zassert_equal(error_position, vectors[index].error_position, "vector %zu", index);
		password_test_assert_record_unchanged();
	}

	/* The position is optional. */
	zassert_equal(password_test_encode("Pa~ss", 0U, false, NULL), -ENOTSUP);
	password_test_assert_record_unchanged();
}

ZTEST(password_slot, test_record_refuses_invalid_arguments)
{
	static const uint8_t password[] = {0x61};
	const struct password_slot_settings settings = {0};
	const struct password_slot_settings no_layout = {.layout = PASSWORD_LAYOUT_COUNT};

	zassert_equal(
		password_slot_encode_record(password, 1U, no_layout, password_test_record, NULL),
		-EINVAL);
	zassert_equal(password_slot_encode_record(NULL, 1U, settings, password_test_record, NULL),
		      -EINVAL);
	zassert_equal(password_slot_encode_record(password, 1U, settings, NULL, NULL), -EINVAL);
	password_test_assert_record_unchanged();
}

ZTEST(password_slot, test_header_of_an_empty_slot)
{
	static const uint8_t zeros[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {0};
	struct password_slot_header header;

	memset(&header, PASSWORD_TEST_FILL, sizeof(header));
	zassert_ok(password_slot_decode_header(zeros, &header));
	zassert_false(header.stored);
	zassert_equal(header.settings.layout, PASSWORD_LAYOUT_DEFAULT);
	zassert_false(header.settings.enter);
	zassert_equal(header.settings.omitted_count, 0U);
	zassert_equal(header.size, 0U);
	zassert_equal(header.character_count, 0U);
	zassert_equal(header.prefix_size, 0U);
}

ZTEST(password_slot, test_header_of_a_stored_password)
{
	struct password_slot_header header;

	zassert_ok(password_slot_decode_header(password_test_header, &header));
	zassert_true(header.stored);
	zassert_equal(header.settings.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_true(header.settings.enter);
	zassert_equal(header.settings.omitted_count, 3U);
	zassert_equal(header.size, 13U);
	zassert_equal(header.character_count, 12U);
	zassert_equal(header.prefix_size, 10U);

	/* The header of every record that encode builds is read back. */
	zassert_ok(password_test_encode("aña", 0U, false, NULL));
	zassert_ok(password_slot_decode_header(password_test_record, &header));
	zassert_equal(header.settings.omitted_count, 0U);
	zassert_equal(header.prefix_size, header.size);

	zassert_ok(password_test_encode_for(PASSWORD_LAYOUT_ENGLISH_UNITED_STATES, "Pa~ss", 1U,
					    false, NULL));
	zassert_ok(password_slot_decode_header(password_test_record, &header));
	zassert_equal(header.settings.layout, PASSWORD_LAYOUT_ENGLISH_UNITED_STATES);
}

ZTEST(password_slot, test_header_refuses_inconsistent_fields)
{
	/* Each vector changes one byte of password_test_header. */
	static const struct {
		uint8_t offset;
		uint8_t value;
	} changes[] = {
		{0, 0x07}, /* Unknown flag. */
		{0, 0x02}, /* Enter without a password. */
		{0, 0x00}, /* No password, but a size. */
		{1, 0x00}, /* Size 0. */
		{1, 0x0b}, /* Fewer bytes than characters. */
		{1, 0x19}, /* More than two bytes per character. */
		{1, 0x81}, /* Size above 128. */
		{2, 0x00}, /* No character. */
		{2, 0x41}, /* 65 characters. */
		{3, 0x0c}, /* Every character left out. */
		{4, 0x0d}, /* Prefix of the whole password, with characters left out. */
		{4, 0x08}, /* Prefix shorter than its characters. */
		{4, 0x0e}, /* Prefix longer than the password. */
		{5, 0x02}, /* Unknown layout. */
		{6, 0x01}, /* Reserved byte. */
		{7, 0x01}, /* Reserved byte. */
	};
	static const uint8_t ones[PASSWORD_SLOT_RECORD_HEADER_SIZE] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	};
	uint8_t bytes[PASSWORD_SLOT_RECORD_HEADER_SIZE];
	struct password_slot_header header;

	ARRAY_FOR_EACH(changes, index) {
		memcpy(bytes, password_test_header, sizeof(bytes));
		bytes[changes[index].offset] = changes[index].value;
		zassert_equal(password_slot_decode_header(bytes, &header), -EBADMSG, "change %zu",
			      index);
	}
	zassert_equal(password_slot_decode_header(ones, &header), -EBADMSG);

	zassert_equal(password_slot_decode_header(NULL, &header), -EINVAL);
	zassert_equal(password_slot_decode_header(password_test_header, NULL), -EINVAL);
}

/** @verifies FR-15 */
ZTEST(password_slot, test_select_the_complete_password_only_with_the_trusted_phone)
{
	struct password_slot_header header;
	struct password_slot_selection selection;

	zassert_ok(password_slot_decode_header(password_test_header, &header));

	/* With the trusted phone: the 13 bytes, then Enter. */
	zassert_ok(password_slot_select(&header, true, &selection));
	zassert_equal(selection.size, 13U);
	zassert_equal(selection.character_count, 12U);
	zassert_equal(selection.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_true(selection.enter);

	/* Without it: the 10 bytes of the first 9 characters, never Enter. */
	zassert_ok(password_slot_select(&header, false, &selection));
	zassert_equal(selection.size, 10U);
	zassert_equal(selection.character_count, 9U);
	zassert_equal(selection.layout, PASSWORD_LAYOUT_SPANISH_SPAIN);
	zassert_false(selection.enter);
}

/** @verifies FR-15 */
ZTEST(password_slot, test_select_refuses_a_slot_typed_only_with_the_trusted_phone)
{
	struct password_slot_header header = {0};
	struct password_slot_selection selection = {0};

	zassert_equal(password_slot_select(&header, true, &selection), -ENOENT);
	zassert_equal(password_slot_select(&header, false, &selection), -ENOENT);

	zassert_ok(password_test_encode("abc", 0U, true, NULL));
	zassert_ok(password_slot_decode_header(password_test_record, &header));
	zassert_equal(password_slot_select(&header, false, &selection), -EACCES);
	zassert_ok(password_slot_select(&header, true, &selection));
	zassert_equal(selection.size, 3U);
	zassert_true(selection.enter);

	zassert_equal(password_slot_select(NULL, true, &selection), -EINVAL);
	zassert_equal(password_slot_select(&header, true, NULL), -EINVAL);
}

ZTEST(password_slot, test_check_selection_before_typing)
{
	static const uint8_t ascii[] = "Contrasena-1";
	static const uint8_t with_tilde[] = "Contr~se\xc3\xb1";
	static const uint8_t cut[] = "Contrase\xc3";
	struct password_slot_header header;
	struct password_slot_selection complete;
	struct password_slot_selection prefix;
	struct password_slot_selection other;

	zassert_ok(password_slot_decode_header(password_test_header, &header));
	zassert_ok(password_slot_select(&header, true, &complete));
	zassert_ok(password_slot_select(&header, false, &prefix));

	zassert_ok(password_slot_check_selection(&complete, password_test_password));
	zassert_ok(password_slot_check_selection(&prefix, password_test_password));

	/* Another number of characters, a character of no layout, a cut sequence. */
	zassert_equal(password_slot_check_selection(&prefix, ascii), -EBADMSG);
	zassert_equal(password_slot_check_selection(&prefix, with_tilde), -EBADMSG);
	zassert_equal(password_slot_check_selection(&prefix, cut), -EBADMSG);

	/* A layout that does not type ñ. */
	other = prefix;
	other.layout = PASSWORD_LAYOUT_ENGLISH_UNITED_STATES;
	zassert_equal(password_slot_check_selection(&other, password_test_password), -EBADMSG);

	other.layout = PASSWORD_LAYOUT_COUNT;
	zassert_equal(password_slot_check_selection(&other, password_test_password), -EINVAL);
	zassert_equal(password_slot_check_selection(NULL, password_test_password), -EINVAL);
	zassert_equal(password_slot_check_selection(&prefix, NULL), -EINVAL);
}
