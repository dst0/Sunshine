/**
 * @file src/compat/moonlight.h
 * @brief Import Moonlight's internal C declarations with C++ atomic support.
 */
#pragma once

// standard includes
// C++23's compatibility header defines atomic types using C++ templates. Load it before the C linkage block.
#include <stdatomic.h>

// lib includes
extern "C" {
#include <moonlight-common-c/src/Limelight-internal.h>
}

#ifndef SS_ENC_AES_256_GCM
#define SS_ENC_AES_256_GCM 0x08
#endif
#ifndef SS_ENC_AUDIO_GCM
#define SS_ENC_AUDIO_GCM 0x10
#endif
