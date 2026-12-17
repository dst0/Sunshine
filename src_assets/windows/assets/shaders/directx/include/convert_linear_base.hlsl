#include "include/common.hlsl"

cbuffer sdr_white_level_cbuffer : register(b1) {
    float inv_sdr_white_scale;
};

float3 CONVERT_FUNCTION(float3 input)
{
    return ApplySRGBCurve(saturate(input * inv_sdr_white_scale));
}
