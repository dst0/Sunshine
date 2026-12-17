Texture2D image : register(t0);
SamplerState def_sampler : register(s0);

cbuffer packed_ycocgr_cbuffer : register(b0) {
    int2 in_size;
    int2 logical_size;
    int4 layout;  // x = tile_w, y = split_x, z = tile_h, w = rotate_steps
    int4 content;  // x = content_x, y = content_y, z = content_w, w = content_h
    float packed_inv_sdr_white_scale;
    float3 packed_padding;
};

#include "include/base_vs_types.hlsl"

int floor_div2(int v)
{
    return (v >= 0) ? (v >> 1) : -((-v + 1) >> 1);
}

float main_ps(vertex_t input) : SV_Target
{
    int dx = int(input.viewpoint_pos.x);
    int dy = int(input.viewpoint_pos.y);

    int logical_w = logical_size.x;
    int logical_h = logical_size.y;
    int tile_w = layout.x;
    int split_x = layout.y;
    int tile_h = layout.z;
    int rotate_steps = layout.w;

    int sx = 0;
    int sy = 0;
    int channel = 0;

    if (dx < tile_w) {
        sx = min(dx, logical_w - 1);
        if (dy < tile_h) {
            sy = min(dy, logical_h - 1);
            channel = 0;
        } else {
            sy = min(dy - tile_h, logical_h - 1);
            channel = 1;
        }
    } else {
        int rx = dx - tile_w;
        if (dy < tile_h) {
            sx = min(rx, split_x - 1);
            sy = min(dy, logical_h - 1);
        } else {
            sx = min(split_x + rx, logical_w - 1);
            sy = min(dy - tile_h, logical_h - 1);
        }
        channel = 2;
    }

    sx = clamp(sx, 0, logical_w - 1);
    sy = clamp(sy, 0, logical_h - 1);

    float3 rgb = float3(0.0, 0.0, 0.0);
    if (sx >= content.x && sx < content.x + content.z &&
        sy >= content.y && sy < content.y + content.w) {
        int lx = sx - content.x;
        int ly = sy - content.y;

        if (content.z == in_size.x && content.w == in_size.y) {
            int tx = lx;
            int ty = ly;
            if (rotate_steps == 1) {
                tx = ly;
                ty = in_size.x - 1 - lx;
            } else if (rotate_steps == 2) {
                tx = in_size.x - 1 - lx;
                ty = in_size.y - 1 - ly;
            } else if (rotate_steps == 3) {
                tx = in_size.y - 1 - ly;
                ty = lx;
            }
            rgb = image.Load(int3(tx, ty, 0)).rgb;
        } else {
            float2 uv = (float2(lx, ly) + 0.5) / float2(content.zw);
            if (rotate_steps == 1) {
                uv = float2(uv.y, 1.0 - uv.x);
            } else if (rotate_steps == 2) {
                uv = float2(1.0 - uv.x, 1.0 - uv.y);
            } else if (rotate_steps == 3) {
                uv = float2(1.0 - uv.y, uv.x);
            }
            rgb = image.SampleLevel(def_sampler, uv, 0).rgb;
        }
    }

    rgb = CONVERT_FUNCTION(rgb);

    int3 c = int3(round(saturate(rgb) * 255.0));
    int co = c.r - c.b;
    int t = c.b + floor_div2(co);
    int cg = c.g - t;
    int y = t + floor_div2(cg);

    int val10 = 0;
    if (channel == 0) {
        val10 = 4 * y;
    } else if (channel == 1) {
        val10 = 512 + 2 * co;
    } else {
        val10 = 512 + 2 * cg;
    }

    return float(val10 * 64) / 65535.0;
}
