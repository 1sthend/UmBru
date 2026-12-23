/*
 * Fingerprint constants shared by every stub module.
 *
 * build.py runs tools/fingerprint.py before compiling the stub, which writes
 * fp_build.h into the object directory (added with /I).  Without that header
 * the legacy values are used so the sources still compile standalone.
 * Nothing else may define these constants.
 */
#ifndef UMBRA_FP_H
#define UMBRA_FP_H

#if defined(__has_include)
#if __has_include("fp_build.h")
#include "fp_build.h"
#endif
#endif

#ifndef FP_STUB_MAGIC
#define FP_STUB_MAGIC 0x3153584Eu
#endif
#ifndef FP_STUB_MAGIC_KEY
#define FP_STUB_MAGIC_KEY 0xA5A5A5A5u
#endif
#ifndef FP_NXIT_TAG
#define FP_NXIT_TAG 0x4E584954u
#endif
#ifndef FP_NXRS_TAG
#define FP_NXRS_TAG 0x4E585253u
#endif
#ifndef FP_NXIC_TAG
#define FP_NXIC_TAG 0x4E584943u
#endif
#ifndef FP_ABS_MAGIC
#define FP_ABS_MAGIC 0x3152584Eu
#endif
#ifndef FP_ABS_MAGIC_DONE
#define FP_ABS_MAGIC_DONE 0x3252584Eu
#endif

#endif
