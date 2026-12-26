/**
 * @file src/confighttp.h
 * @brief Declarations for the headless loopback JSON control API server.
 */
#pragma once

// standard includes
#include <string>

namespace confighttp {
  constexpr std::size_t MIN_CORE_TOKEN_LEN = 32;

  /**
   * @brief Load and validate the LINKPULSE_CORE_TOKEN environment variable.
   * @return The bearer token string if present and >= MIN_CORE_TOKEN_LEN, otherwise empty string.
   */
  std::string load_core_token();

  /**
   * @brief Start the loopback-only HTTP JSON control server on 127.0.0.1:0.
   */
  void start();
}  // namespace confighttp
