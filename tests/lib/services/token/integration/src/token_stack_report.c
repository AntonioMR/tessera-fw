/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the token service on the badge target: run every suite, then report the
 * peak use of the stack of the Token queue, which the Renode suite of tests/system/token/ checks
 * against the margin of the stack sizes. Every command has run on the queue by then, with its
 * local cryptography (the ECDH of the decryption key, its wrapping) and the factory reset; the
 * operations of the secure element run on the Crypto queue, measured by tests/system/crypto/.
 */

#include <stddef.h>

#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include <tessera/module_runtime.h>

/**
 * @brief Run every test suite, report the stack use of the Token queue, then check that every
 * suite ran. Replaces the test_main() of Ztest.
 */
void test_main(void)
{
	const struct module_runtime_module *module = module_runtime_get_by_name("token");
	size_t unused = 0;

	ztest_run_all(NULL, false, 1, 1);

	if ((module != NULL) && (module_runtime_stack_unused_get(module, &unused) == 0)) {
		printk("Token queue stack: %zu of %zu bytes used\n", module->stack_size - unused,
		       module->stack_size);
	} else {
		printk("Token queue stack: not measured\n");
	}

	ztest_verify_all_test_suites_ran();
}
