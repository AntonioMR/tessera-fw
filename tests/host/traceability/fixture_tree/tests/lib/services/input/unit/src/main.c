#include <zephyr/ztest.h>

ZTEST_SUITE(input_debounce, NULL, NULL, NULL, NULL, NULL);
ZTEST_SUITE(input_gesture, NULL, NULL, NULL, NULL, NULL);

/** @verifies FR-01 */
ZTEST(input_debounce, test_short_press_is_ignored)
{
}

/**
 * @brief A long press is reported once.
 * @version Not a requirement tag.
 * @verifies FR-02, FR-09
 */
ZTEST(input_debounce, test_long_press_is_reported)
{
}

/** @verifies FR-08 */
ZTEST_F(input_gesture, test_double_press)
{
}

ZTEST(input_gesture, test_without_requirement)
{
}
