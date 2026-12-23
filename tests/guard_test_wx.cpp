// guard_test_wx.cpp - host harness for the guard page protection policy.
//
// Checks that the PAGE_GUARD state machine never asks for a mapping that is
// writable and executable at the same time (W^X), that repeated sequential
// faults do not condemn a page to stay decrypted forever, and that a page
// is only put back under PAGE_GUARD (never left plaintext) after a rearm.
#include "../stub/guard_lock.h"
#include <stdio.h>

static int g_failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		g_failures++; \
	} \
} while (0)

static void no_yield(void)
{
}

static int test_wx_policy(void)
{
	int bad = 0;
	for (int exec = 0; exec < 2; exec++) {
		unsigned long prot = gp_want_prot(exec);
		CHECK(prot == GP_PROT_RX || prot == GP_PROT_RW);
		CHECK((prot & 0x40u) == 0);              // never PAGE_EXECUTE_*
		CHECK(!((prot & 0x04u) && (prot & 0x20u))); // never W and X
		CHECK(((prot & 0x20u) != 0) == (exec != 0));
		if ((prot & 0x40u) || ((prot & 0x04u) && (prot & 0x20u)))
			bad++;
	}
	CHECK(bad == 0);
	return bad;
}

static void test_sequential_faults_still_rearm(void)
{
	GUARD_PAGE p = { 0 };
	for (int i = 0; i < 3; i++) {
		gp_enter(&p);
		int claim = gp_claim_decrypt(&p, no_yield);
		CHECK(claim == (i == 0 ? 0 : 1)); // first wins, rest use the fast path
		if (claim == 0)
			gp_publish_decrypted(&p, i == 0, 0);
		gp_leave(&p);
	}
	CHECK(p.users == 0);
	CHECK(p.faults == 3);
	CHECK(p.shared == 0); // faults alone are not concurrency
	CHECK(gp_claim_rearm(&p) == 1);
	gp_finish_rearm(&p);
	CHECK(p.state == GP_GUARDED);
	CHECK(p.faults == 0);
}

static void test_concurrent_access_keeps_page(void)
{
	GUARD_PAGE p = { 0 };
	gp_enter(&p);
	gp_enter(&p); // two live users: real concurrency
	CHECK(p.shared == 1);
	CHECK(gp_claim_decrypt(&p, no_yield) == 0);
	gp_publish_decrypted(&p, 1, 0);
	CHECK(gp_claim_rearm(&p) == 0); // must not re-encrypt under a user
	gp_leave(&p);
	gp_leave(&p);
}

static void test_ready_fast_path(void)
{
	GUARD_PAGE p = { 0 };
	gp_enter(&p);
	CHECK(gp_claim_decrypt(&p, no_yield) == 0);
	gp_publish_decrypted(&p, 0, 0);
	CHECK(gp_claim_decrypt(&p, no_yield) == 1); // already decrypted
	gp_leave(&p);
}

static void test_rearm_is_exclusive(void)
{
	GUARD_PAGE p = { 0 };
	gp_enter(&p);
	CHECK(gp_claim_decrypt(&p, no_yield) == 0);
	gp_publish_decrypted(&p, 0, 0);
	gp_leave(&p);
	CHECK(gp_claim_rearm(&p) == 1);
	CHECK(p.state == GP_DECRYPTING);
	CHECK(gp_claim_rearm(&p) == 0); // second claimer loses
	gp_abort_rearm(&p);
	CHECK(p.state == GP_READY);
}

static void test_linger_resets(void)
{
	GUARD_PAGE p = { 0 };
	gp_enter(&p);
	CHECK(gp_claim_decrypt(&p, no_yield) == 0);
	p.linger = 9;
	gp_publish_decrypted(&p, 1, 0);
	CHECK(p.linger == 0);       // decrypt starts a fresh linger window
	CHECK(p.exec_seen == 1);
	gp_leave(&p);
	p.linger = 42;
	CHECK(gp_claim_rearm(&p) == 1);
	gp_finish_rearm(&p);
	CHECK(p.linger == 0);       // re-encrypt clears it
	CHECK(p.state == GP_GUARDED);
}

int main(void)
{
	test_wx_policy();
	test_sequential_faults_still_rearm();
	test_concurrent_access_keeps_page();
	test_ready_fast_path();
	test_rearm_is_exclusive();
	test_linger_resets();
	if (g_failures) {
		printf("guard_test_wx: %d failure(s)\n", g_failures);
		return 1;
	}
	printf("guard_test_wx: PASS (W^X policy, rearm after repeated faults, "
	       "concurrent page kept decrypted, bounded linger)\n");
	return 0;
}
