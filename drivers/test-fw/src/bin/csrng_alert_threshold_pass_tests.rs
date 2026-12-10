// Licensed under the Apache-2.0 license

#![no_std]
#![no_main]

use caliptra_drivers_test_bin::verify_csrng_alert_threshold_and_reseed;
use caliptra_test_harness::test_suite;

fn test_csrng_alert_threshold_pass() {
    verify_csrng_alert_threshold_and_reseed(false);
}

test_suite! {
    test_csrng_alert_threshold_pass,
}
