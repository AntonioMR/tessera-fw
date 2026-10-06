/*
 * Tessera firmware - application entry point.
 *
 * Placeholder hello-world used to validate the west workspace bootstrap
 * (issue #39). Replaced by the real application in later M6 issues.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

int main(void)
{
	printk("Tessera firmware: hello from %s\n", CONFIG_BOARD_TARGET);

	return 0;
}
