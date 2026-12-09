/**
 * @file src/platform/linux/wayland_display_mode.cpp
 * @brief Wayland wlr-output-management host resolution switching and revert implementation.
 */

#include "wayland_display_mode.h"

#include "src/logging.h"
#include "wlr-output-management-unstable-v1.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <wayland-client.h>

namespace platf::wayland_mode {
  namespace {
    struct mode_info_t {
      zwlr_output_mode_v1 *proxy = nullptr;
      int width = 0;
      int height = 0;
      int refresh_mhz = 0;
    };

    struct head_info_t {
      zwlr_output_head_v1 *proxy = nullptr;
      std::string name;
      bool enabled = false;
      bool finished = false;
      int width = 0;
      int height = 0;
      int refresh_mhz = 0;
      int x = 0;
      int y = 0;
      std::int32_t transform = WL_OUTPUT_TRANSFORM_NORMAL;
      wl_fixed_t scale = wl_fixed_from_int(1);
      zwlr_output_mode_v1 *current_mode = nullptr;
      std::vector<std::unique_ptr<mode_info_t>> modes;
    };

    struct saved_mode_t {
      std::string head_name;
      int width = 0;
      int height = 0;
      int refresh_mhz = 0;
      int x = 0;
      int y = 0;
      std::int32_t transform = WL_OUTPUT_TRANSFORM_NORMAL;
      wl_fixed_t scale = wl_fixed_from_int(1);
    };

    std::mutex state_mutex;
    std::vector<saved_mode_t> saved_modes;

    struct manager_state_t {
      zwlr_output_manager_v1 *mgr = nullptr;
      std::vector<std::unique_ptr<head_info_t>> heads;
      std::uint32_t serial = 0;
      bool done = false;
      bool finished = false;
    };

    struct config_result_t {
      bool done = false;
      bool succeeded = false;
    };

    const zwlr_output_mode_v1_listener mode_listener = {
      .size = [](void *data, zwlr_output_mode_v1 *, std::int32_t w, std::int32_t h) {
        auto *m = static_cast<mode_info_t *>(data);
        m->width = w;
        m->height = h;
      },
      .refresh = [](void *data, zwlr_output_mode_v1 *, std::int32_t refresh) {
        static_cast<mode_info_t *>(data)->refresh_mhz = refresh;
      },
      .preferred = [](void *, zwlr_output_mode_v1 *) {
      },
      .finished = [](void *, zwlr_output_mode_v1 *) {
      },
    };

    const zwlr_output_head_v1_listener head_listener = {
      .name = [](void *data, zwlr_output_head_v1 *, const char *name) {
        static_cast<head_info_t *>(data)->name = name ? name : "";
      },
      .description = [](void *, zwlr_output_head_v1 *, const char *) {
      },
      .physical_size = [](void *, zwlr_output_head_v1 *, std::int32_t, std::int32_t) {
      },
      .mode = [](void *data, zwlr_output_head_v1 *, zwlr_output_mode_v1 *mode) {
        auto *head = static_cast<head_info_t *>(data);
        auto info = std::make_unique<mode_info_t>();
        info->proxy = mode;
        zwlr_output_mode_v1_add_listener(mode, &mode_listener, info.get());
        head->modes.push_back(std::move(info));
      },
      .enabled = [](void *data, zwlr_output_head_v1 *, std::int32_t enabled) {
        static_cast<head_info_t *>(data)->enabled = (enabled != 0);
      },
      .current_mode = [](void *data, zwlr_output_head_v1 *, zwlr_output_mode_v1 *mode) {
        auto *head = static_cast<head_info_t *>(data);
        head->current_mode = mode;
        for (const auto &m : head->modes) {
          if (m->proxy == mode) {
            head->width = m->width;
            head->height = m->height;
            head->refresh_mhz = m->refresh_mhz;
            break;
          }
        }
      },
      .position = [](void *data, zwlr_output_head_v1 *, std::int32_t x, std::int32_t y) {
        auto *head = static_cast<head_info_t *>(data);
        head->x = x;
        head->y = y;
      },
      .transform = [](void *data, zwlr_output_head_v1 *, std::int32_t transform) {
        static_cast<head_info_t *>(data)->transform = transform;
      },
      .scale = [](void *data, zwlr_output_head_v1 *, wl_fixed_t scale) {
        static_cast<head_info_t *>(data)->scale = scale;
      },
      .finished = [](void *data, zwlr_output_head_v1 *) {
        static_cast<head_info_t *>(data)->finished = true;
      },
      .make = [](void *, zwlr_output_head_v1 *, const char *) {
      },
      .model = [](void *, zwlr_output_head_v1 *, const char *) {
      },
      .serial_number = [](void *, zwlr_output_head_v1 *, const char *) {
      },
      .adaptive_sync = [](void *, zwlr_output_head_v1 *, std::uint32_t) {
      },
    };

    const zwlr_output_manager_v1_listener mgr_listener = {
      .head = [](void *data, zwlr_output_manager_v1 *, zwlr_output_head_v1 *head) {
        auto *st = static_cast<manager_state_t *>(data);
        auto info = std::make_unique<head_info_t>();
        info->proxy = head;
        zwlr_output_head_v1_add_listener(head, &head_listener, info.get());
        st->heads.push_back(std::move(info));
      },
      .done = [](void *data, zwlr_output_manager_v1 *, std::uint32_t serial) {
        auto *st = static_cast<manager_state_t *>(data);
        st->serial = serial;
        st->done = true;
      },
      .finished = [](void *data, zwlr_output_manager_v1 *) {
        static_cast<manager_state_t *>(data)->finished = true;
      },
    };

    const zwlr_output_configuration_v1_listener cfg_listener = {
      .succeeded = [](void *data, zwlr_output_configuration_v1 *) {
        auto *res = static_cast<config_result_t *>(data);
        res->succeeded = true;
        res->done = true;
      },
      .failed = [](void *data, zwlr_output_configuration_v1 *) {
        auto *res = static_cast<config_result_t *>(data);
        res->succeeded = false;
        res->done = true;
      },
      .cancelled = [](void *data, zwlr_output_configuration_v1 *) {
        auto *res = static_cast<config_result_t *>(data);
        res->succeeded = false;
        res->done = true;
      },
    };

    struct wl_ctx_t {
      wl_display *display = nullptr;
      wl_registry *registry = nullptr;
      manager_state_t state;

      ~wl_ctx_t() {
        for (auto &h : state.heads) {
          for (auto &m : h->modes) {
            if (m->proxy) {
              zwlr_output_mode_v1_destroy(m->proxy);
            }
          }
          if (h->proxy) {
            zwlr_output_head_v1_destroy(h->proxy);
          }
        }
        if (state.mgr) {
          zwlr_output_manager_v1_stop(state.mgr);
          zwlr_output_manager_v1_destroy(state.mgr);
        }
        if (registry) {
          wl_registry_destroy(registry);
        }
        if (display) {
          wl_display_disconnect(display);
        }
      }
    };

    bool connect_output_manager(wl_ctx_t &ctx) {
      const auto *wl_disp = std::getenv("WAYLAND_DISPLAY");
      if (!wl_disp || *wl_disp == '\0') {
        return false;
      }
      ctx.display = wl_display_connect(wl_disp);
      if (!ctx.display) {
        return false;
      }
      static const wl_registry_listener reg_listener = {
        .global = [](void *data, wl_registry *reg, std::uint32_t name, const char *iface, std::uint32_t ver) {
          auto *c = static_cast<wl_ctx_t *>(data);
          if (std::string_view {iface} == zwlr_output_manager_v1_interface.name && !c->state.mgr) {
            c->state.mgr = static_cast<zwlr_output_manager_v1 *>(
              wl_registry_bind(reg, name, &zwlr_output_manager_v1_interface, std::min(ver, 3u))
            );
            zwlr_output_manager_v1_add_listener(c->state.mgr, &mgr_listener, &c->state);
          }
        },
        .global_remove = [](void *, wl_registry *, std::uint32_t) {
        },
      };
      ctx.registry = wl_display_get_registry(ctx.display);
      if (!ctx.registry) {
        return false;
      }
      wl_registry_add_listener(ctx.registry, &reg_listener, &ctx);
      wl_display_roundtrip(ctx.display);
      if (!ctx.state.mgr) {
        return false;
      }
      // Dispatch until initial manager.done populates all heads and current_mode.
      for (int i = 0; i < 8 && !ctx.state.done && !ctx.state.finished; ++i) {
        if (wl_display_roundtrip(ctx.display) < 0) {
          return false;
        }
      }
      // Refresh current_mode fields in case current_mode arrived before mode size/refresh.
      for (auto &h : ctx.state.heads) {
        if (h->current_mode) {
          for (const auto &m : h->modes) {
            if (m->proxy == h->current_mode) {
              h->width = m->width;
              h->height = m->height;
              h->refresh_mhz = m->refresh_mhz;
              break;
            }
          }
        }
      }
      return ctx.state.done && !ctx.state.heads.empty();
    }

    head_info_t *pick_head(manager_state_t &st, std::string_view preferred_name = {}) {
      std::vector<head_candidate_t> candidates;
      candidates.reserve(st.heads.size());
      for (const auto &h : st.heads) {
        if (!h) {
          candidates.push_back(head_candidate_t {.finished = true});
          continue;
        }
        candidates.push_back(head_candidate_t {
          .name = h->name,
          .enabled = h->enabled,
          .finished = h->finished,
        });
      }
      const auto idx = select_target_head_index(candidates, preferred_name);
      return idx ? st.heads[*idx].get() : nullptr;
    }

    zwlr_output_mode_v1 *find_matching_mode(const head_info_t &head, int width, int height, int refresh_mhz) {
      zwlr_output_mode_v1 *fallback_match = nullptr;
      for (const auto &m : head.modes) {
        if (!m->proxy || m->width != width || m->height != height) {
          continue;
        }
        if (refresh_mhz > 0 && std::abs(m->refresh_mhz - refresh_mhz) <= 500) {
          return m->proxy;
        }
        if (refresh_mhz <= 0 && !fallback_match) {
          fallback_match = m->proxy;
        }
      }
      return fallback_match;
    }

    bool apply_mode(wl_ctx_t &ctx, head_info_t &head, int width, int height, int refresh_mhz, int x, int y, std::int32_t transform, wl_fixed_t scale) {
      auto *cfg = zwlr_output_manager_v1_create_configuration(ctx.state.mgr, ctx.state.serial);
      if (!cfg) {
        return false;
      }
      config_result_t res {};
      zwlr_output_configuration_v1_add_listener(cfg, &cfg_listener, &res);

      std::vector<zwlr_output_configuration_head_v1 *> cfg_heads;
      cfg_heads.reserve(ctx.state.heads.size());
      auto cleanup_cfg = [&]() {
        for (auto *ch : cfg_heads) {
          zwlr_output_configuration_head_v1_destroy(ch);
        }
        zwlr_output_configuration_v1_destroy(cfg);
      };

      for (const auto &h : ctx.state.heads) {
        if (!h || h->finished || !h->proxy) {
          continue;
        }
        if (h.get() == &head) {
          auto *cfg_head = zwlr_output_configuration_v1_enable_head(cfg, h->proxy);
          if (!cfg_head) {
            cleanup_cfg();
            return false;
          }
          cfg_heads.push_back(cfg_head);
          if (auto *matched = find_matching_mode(*h, width, height, refresh_mhz)) {
            zwlr_output_configuration_head_v1_set_mode(cfg_head, matched);
          } else {
            zwlr_output_configuration_head_v1_set_custom_mode(cfg_head, width, height, refresh_mhz);
          }
          zwlr_output_configuration_head_v1_set_position(cfg_head, x, y);
          zwlr_output_configuration_head_v1_set_transform(cfg_head, transform);
          zwlr_output_configuration_head_v1_set_scale(cfg_head, scale);
        } else if (!h->enabled) {
          zwlr_output_configuration_v1_disable_head(cfg, h->proxy);
        } else {
          auto *cfg_head = zwlr_output_configuration_v1_enable_head(cfg, h->proxy);
          if (!cfg_head) {
            cleanup_cfg();
            return false;
          }
          cfg_heads.push_back(cfg_head);
          if (h->current_mode) {
            zwlr_output_configuration_head_v1_set_mode(cfg_head, h->current_mode);
          } else if (h->width > 0 && h->height > 0) {
            zwlr_output_configuration_head_v1_set_custom_mode(cfg_head, h->width, h->height, h->refresh_mhz);
          }
          zwlr_output_configuration_head_v1_set_position(cfg_head, h->x, h->y);
          zwlr_output_configuration_head_v1_set_transform(cfg_head, h->transform);
          zwlr_output_configuration_head_v1_set_scale(cfg_head, h->scale > 0 ? h->scale : wl_fixed_from_int(1));
        }
      }

      zwlr_output_configuration_v1_apply(cfg);

      while (!res.done && !ctx.state.finished) {
        if (wl_display_dispatch(ctx.display) < 0) {
          break;
        }
      }
      cleanup_cfg();
      wl_display_flush(ctx.display);
      return res.succeeded;
    }
  }  // namespace

  std::optional<std::size_t> select_target_head_index(
    const std::vector<head_candidate_t> &heads,
    std::string_view preferred_output
  ) {
    if (!preferred_output.empty()) {
      for (std::size_t i = 0; i < heads.size(); ++i) {
        if (!heads[i].finished && heads[i].name == preferred_output) {
          return i;
        }
      }
      const bool all_digits = std::ranges::all_of(preferred_output, [](unsigned char ch) {
        return std::isdigit(ch) != 0;
      });
      if (all_digits) {
        std::size_t target_idx = 0;
        const auto *begin = preferred_output.data();
        const auto *end = preferred_output.data() + preferred_output.size();
        if (const auto [ptr, ec] = std::from_chars(begin, end, target_idx); ec == std::errc {} && ptr == end) {
          std::size_t active_idx = 0;
          for (std::size_t i = 0; i < heads.size(); ++i) {
            if (heads[i].finished || !heads[i].enabled) {
              continue;
            }
            if (active_idx == target_idx) {
              return i;
            }
            ++active_idx;
          }
        }
      }
    }
    for (std::size_t i = 0; i < heads.size(); ++i) {
      if (!heads[i].finished && heads[i].enabled) {
        return i;
      }
    }
    for (std::size_t i = 0; i < heads.size(); ++i) {
      if (!heads[i].finished) {
        return i;
      }
    }
    return std::nullopt;
  }

  bool validate_mode_params(int width, int height, int fps) {
    return width >= 640 && width <= 7680 && (width % 2) == 0 &&
           height >= 480 && height <= 4320 && (height % 2) == 0 &&
           fps >= 24 && fps <= 240;
  }

  bool apply_and_maybe_save(int width, int height, int fps, bool revert, std::string_view preferred_output) {
    if (!validate_mode_params(width, height, fps)) {
      BOOST_LOG(warning) << "Rejected invalid Wayland mode parameters: " << width << 'x' << height << '@' << fps;
      return false;
    }

    std::lock_guard lock(state_mutex);
    wl_ctx_t ctx;
    if (!connect_output_manager(ctx)) {
      BOOST_LOG(warning) << "Wayland wlr-output-management unavailable; skipping resolution switch";
      return false;
    }

    auto *head = pick_head(ctx.state, preferred_output);
    if (!head) {
      return false;
    }

    if (!revert) {
      std::erase_if(saved_modes, [&](const saved_mode_t &s) {
        return s.head_name == head->name;
      });
    }

    const int target_mhz = fps * 1000;
    if (head->enabled && head->width == width && head->height == height && (head->refresh_mhz == 0 || std::abs(head->refresh_mhz - target_mhz) <= 500)) {
      return true;
    }

    const auto already_saved = std::any_of(saved_modes.begin(), saved_modes.end(), [&](const saved_mode_t &s) {
      return s.head_name == head->name;
    });
    const wl_fixed_t scale = head->scale > 0 ? head->scale : wl_fixed_from_int(1);
    std::optional<saved_mode_t> pending_save;
    if (revert && !already_saved) {
      pending_save = saved_mode_t {
        .head_name = head->name,
        .width = head->width > 0 ? head->width : 1920,
        .height = head->height > 0 ? head->height : 1080,
        .refresh_mhz = head->refresh_mhz > 0 ? head->refresh_mhz : 60000,
        .x = head->x,
        .y = head->y,
        .transform = head->transform,
        .scale = scale,
      };
    }

    if (!apply_mode(ctx, *head, width, height, target_mhz, head->x, head->y, head->transform, scale)) {
      BOOST_LOG(warning) << "Wayland wlr-output-management refused mode " << width << 'x' << height << '@' << fps;
      return false;
    }
    if (pending_save) {
      saved_modes.push_back(std::move(*pending_save));
    }
    BOOST_LOG(info) << "Switched Wayland output [" << head->name << "] to " << width << 'x' << height << '@' << fps;
    return true;
  }

  std::optional<std::pair<int, int>> query_output_resolution(std::string_view preferred_output) {
    std::lock_guard lock(state_mutex);
    wl_ctx_t ctx;
    if (!connect_output_manager(ctx)) {
      return std::nullopt;
    }
    const auto *head = pick_head(ctx.state, preferred_output);
    if (!head || head->width <= 0 || head->height <= 0) {
      return std::nullopt;
    }
    return std::pair {head->width, head->height};
  }

  void revert_if_saved() {
    std::lock_guard lock(state_mutex);
    if (saved_modes.empty()) {
      return;
    }

    wl_ctx_t ctx;
    if (!connect_output_manager(ctx)) {
      BOOST_LOG(warning) << "Failed to revert Wayland output(s): wlr-output-management unavailable";
      return;
    }

    std::vector<saved_mode_t> remaining;
    for (auto it = saved_modes.rbegin(); it != saved_modes.rend(); ++it) {
      const auto &target = *it;
      head_info_t *head = nullptr;
      for (auto &h : ctx.state.heads) {
        if (h && !h->finished && h->name == target.head_name) {
          head = h.get();
          break;
        }
      }
      if (!head) {
        BOOST_LOG(warning) << "Failed to revert Wayland output [" << target.head_name << "]: output not found";
        continue;
      }
      if (!apply_mode(ctx, *head, target.width, target.height, target.refresh_mhz, target.x, target.y, target.transform, target.scale)) {
        BOOST_LOG(warning) << "Failed to revert Wayland output [" << head->name << "] to " << target.width << 'x' << target.height;
        remaining.push_back(target);
        continue;
      }
      BOOST_LOG(info) << "Reverted Wayland output [" << head->name << "] to " << target.width << 'x' << target.height;
    }
    std::reverse(remaining.begin(), remaining.end());
    saved_modes = std::move(remaining);
  }

  bool has_saved_mode() {
    std::lock_guard lock(state_mutex);
    return !saved_modes.empty();
  }
}  // namespace platf::wayland_mode
