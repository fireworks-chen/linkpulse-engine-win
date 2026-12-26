/**
 * @file src/confighttp.cpp
 * @brief Definitions for the LinkPulse loopback-only ephemeral Bearer JSON control API.
 */
#define BOOST_BIND_GLOBAL_PLACEHOLDERS

// standard includes
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

// lib includes
#include <boost/algorithm/string.hpp>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <Simple-Web-Server/server_http.hpp>

// local includes
#include "config.h"
#include "confighttp.h"
#include "crypto.h"
#include "display_device.h"
#include "entry_handler.h"
#include "file_handler.h"
#include "globals.h"
#include "httpcommon.h"
#include "logging.h"
#include "network.h"
#include "nvhttp.h"
#include "platform/common.h"
#include "process.h"
#include "rtsp.h"
#include "stream.h"
#include "utility.h"
#include "video.h"

#ifdef _WIN32
  #include <windows.h>
  #include "platform/windows/misc.h"
  #include "platform/windows/utils.h"
#else
  #include <unistd.h>
#endif

using namespace std::literals;

namespace confighttp {
  using http_server_t = SimpleWeb::Server<SimpleWeb::HTTP>;
  using resp_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Response>;
  using req_http_t = std::shared_ptr<typename SimpleWeb::ServerBase<SimpleWeb::HTTP>::Request>;

  namespace {
    std::string active_core_token;

    std::uint32_t current_pid() {
#ifdef _WIN32
      return static_cast<std::uint32_t>(GetCurrentProcessId());
#else
      return static_cast<std::uint32_t>(getpid());
#endif
    }

    SimpleWeb::CaseInsensitiveMultimap json_headers() {
      SimpleWeb::CaseInsensitiveMultimap headers;
      headers.emplace("Content-Type", "application/json");
      headers.emplace("Cache-Control", "no-store");
      return headers;
    }

    void print_req(const req_http_t &request) {
      BOOST_LOG(debug) << "API METHOD :: "sv << request->method << " PATH :: "sv << request->path;
    }

    void send_response(resp_http_t response, const nlohmann::json &output_tree) {
      response->write(output_tree.dump(), json_headers());
    }

    void send_unauthorized(resp_http_t response, req_http_t request) {
      auto address = net::addr_to_normalized_string(request->remote_endpoint().address());
      BOOST_LOG(warning) << "Control API: ["sv << address << "] -- unauthorized"sv;
      constexpr SimpleWeb::StatusCode code = SimpleWeb::StatusCode::client_error_unauthorized;
      nlohmann::json tree {
        {"status_code", static_cast<int>(code)},
        {"status", false},
        {"error", "Unauthorized"},
      };
      response->write(code, tree.dump(), json_headers());
    }

    void send_forbidden(resp_http_t response, req_http_t request) {
      auto address = net::addr_to_normalized_string(request->remote_endpoint().address());
      BOOST_LOG(warning) << "Control API: ["sv << address << "] -- forbidden (non-loopback)"sv;
      constexpr SimpleWeb::StatusCode code = SimpleWeb::StatusCode::client_error_forbidden;
      nlohmann::json tree {
        {"status_code", static_cast<int>(code)},
        {"status", false},
        {"error", "Forbidden"},
      };
      response->write(code, tree.dump(), json_headers());
    }

    void not_found(resp_http_t response, [[maybe_unused]] req_http_t request) {
      constexpr SimpleWeb::StatusCode code = SimpleWeb::StatusCode::client_error_not_found;
      nlohmann::json tree {
        {"status_code", static_cast<int>(code)},
        {"status", false},
        {"error", "Not Found"},
      };
      response->write(code, tree.dump(), json_headers());
    }

    void bad_request(resp_http_t response, [[maybe_unused]] req_http_t request, const std::string &error_message = "Bad Request") {
      constexpr SimpleWeb::StatusCode code = SimpleWeb::StatusCode::client_error_bad_request;
      nlohmann::json tree {
        {"status_code", static_cast<int>(code)},
        {"status", false},
        {"error", error_message},
      };
      response->write(code, tree.dump(), json_headers());
    }

    bool authenticate(resp_http_t response, req_http_t request) {
      auto remote_addr = net::normalize_address(request->remote_endpoint().address());
      if (!remote_addr.is_loopback()) {
        send_forbidden(response, request);
        return false;
      }

      if (active_core_token.empty()) {
        send_unauthorized(response, request);
        return false;
      }

      auto auth_it = request->header.find("Authorization");
      if (auth_it == request->header.end()) {
        send_unauthorized(response, request);
        return false;
      }

      constexpr std::string_view bearer_prefix = "Bearer "sv;
      const std::string &header_val = auth_it->second;
      if (header_val.size() <= bearer_prefix.size() ||
          std::string_view(header_val.data(), bearer_prefix.size()) != bearer_prefix) {
        send_unauthorized(response, request);
        return false;
      }

      std::string_view provided(header_val.data() + bearer_prefix.size(), header_val.size() - bearer_prefix.size());
      if (provided.size() != active_core_token.size() ||
          CRYPTO_memcmp(provided.data(), active_core_token.data(), active_core_token.size()) != 0) {
        send_unauthorized(response, request);
        return false;
      }

      return true;
    }

    bool validate_json_content_type(resp_http_t response, req_http_t request, bool allow_empty = false) {
      auto content_type_it = request->header.find("Content-Type");
      if (content_type_it == request->header.end()) {
        if (allow_empty && request->content.size() == 0) {
          return true;
        }
        bad_request(response, request, "Content-Type header must be application/json");
        return false;
      }

      std::string actual = content_type_it->second;
      auto semicolon = actual.find(';');
      if (semicolon != std::string::npos) {
        actual = actual.substr(0, semicolon);
      }
      boost::algorithm::trim(actual);
      boost::algorithm::to_lower(actual);

      if (actual != "application/json") {
        bad_request(response, request, "Content-Type mismatch");
        return false;
      }
      return true;
    }

    void getStatus(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request)) {
        return;
      }
      print_req(request);

      auto enc = video::get_encoder_status();
      auto active_uuids = rtsp_stream::get_all_session_uuids();
      nlohmann::json active_uuids_json = nlohmann::json::array();
      for (const auto &uuid : active_uuids) {
        active_uuids_json.push_back(uuid);
      }

      bool vdisplay_ready = false;
      int vdisplay_status = -1;
      std::string gpu_adapter;
#ifdef _WIN32
      vdisplay_ready = (proc::vDisplayDriverStatus == VDISPLAY::DRIVER_STATUS::OK);
      vdisplay_status = static_cast<int>(proc::vDisplayDriverStatus);
      gpu_adapter = platf::get_gpu_adapter_name();
#endif

      nlohmann::json output {
        {"status", true},
        {"platform", SUNSHINE_PLATFORM},
        {"version", PROJECT_VERSION},
        {"pid", current_pid()},
        {"host_uuid", http::unique_id},
        {"host_name", config::nvhttp.sunshine_name},
        {"spki_sha256", http::cert_spki_sha256},
        {"vdisplay_ready", vdisplay_ready},
        {"vdisplay_status", vdisplay_status},
        {"gpu_adapter", gpu_adapter},
        {"encoder", enc.name},
        {"encoders", {
          {"h264", enc.h264},
          {"hevc", enc.hevc},
          {"hevc_10bit", enc.hevc_10bit},
          {"av1", enc.av1},
          {"av1_10bit", enc.av1_10bit},
          {"yuv444", enc.yuv444},
        }},
        {"active_sessions", rtsp_stream::session_count()},
        {"active_session_uuids", active_uuids_json},
        {"running_app_uuid", proc::proc.get_running_app_uuid()},
        {"http_port", net::map_port(nvhttp::PORT_HTTP)},
        {"https_port", net::map_port(nvhttp::PORT_HTTPS)},
        {"rtsp_port", net::map_port(rtsp_stream::RTSP_SETUP_PORT)},
        {"video_port", net::map_port(stream::VIDEO_STREAM_PORT)},
        {"control_port", net::map_port(stream::CONTROL_PORT)},
        {"audio_port", net::map_port(stream::AUDIO_STREAM_PORT)},
      };
      send_response(response, output);
    }

    void getApps(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request)) {
        return;
      }
      print_req(request);

      try {
        std::string content = file_handler::read_file(config::stream.file_apps.c_str());
        nlohmann::json file_tree = nlohmann::json::parse(content);
        file_tree["current_app"] = proc::proc.get_running_app_uuid();
        file_tree["host_uuid"] = http::unique_id;
        file_tree["host_name"] = config::nvhttp.sunshine_name;
        send_response(response, file_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "GetApps: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void closeApp(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request, true)) {
        return;
      }
      print_req(request);

      proc::proc.terminate(false, false);
      nlohmann::json output_tree {{"status", true}};
      send_response(response, output_tree);
    }

    void getClients(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request)) {
        return;
      }
      print_req(request);

      nlohmann::json output_tree;
      output_tree["named_certs"] = nvhttp::get_all_clients();
#ifdef _WIN32
      output_tree["platform"] = "windows";
#endif
      output_tree["status"] = true;
      send_response(response, output_tree);
    }

    void updateClient(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request)) {
        return;
      }
      print_req(request);

      std::stringstream ss;
      ss << request->content.rdbuf();
      try {
        nlohmann::json input_tree = nlohmann::json::parse(ss.str());
        nlohmann::json output_tree;
        std::string uuid = input_tree.value("uuid", "");
        std::string name = input_tree.value("name", "");
        std::string display_mode = input_tree.value("display_mode", "");
        bool enable_legacy_ordering = input_tree.value("enable_legacy_ordering", true);
        bool allow_client_commands = input_tree.value("allow_client_commands", true);
        bool always_use_virtual_display = input_tree.value("always_use_virtual_display", false);
        auto do_cmds = nvhttp::extract_command_entries(input_tree, "do");
        auto undo_cmds = nvhttp::extract_command_entries(input_tree, "undo");
        auto perm = static_cast<crypto::PERM>(
          input_tree.value("perm", static_cast<uint32_t>(crypto::PERM::_no)) &
          static_cast<uint32_t>(crypto::PERM::_all)
        );
        output_tree["status"] = nvhttp::update_device_info(
          uuid,
          name,
          display_mode,
          do_cmds,
          undo_cmds,
          perm,
          enable_legacy_ordering,
          allow_client_commands,
          always_use_virtual_display
        );
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "UpdateClient: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void unpair(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request)) {
        return;
      }
      print_req(request);

      std::stringstream ss;
      ss << request->content.rdbuf();
      try {
        nlohmann::json input_tree = nlohmann::json::parse(ss.str());
        nlohmann::json output_tree;
        std::string uuid = input_tree.value("uuid", "");
        output_tree["status"] = nvhttp::unpair_client(uuid);
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "Unpair: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void unpairAll(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request, true)) {
        return;
      }
      print_req(request);

      nvhttp::erase_all_clients();
      rtsp_stream::terminate_sessions();
      proc::proc.terminate(false, false);
      nlohmann::json output_tree {{"status", true}};
      send_response(response, output_tree);
    }

    void disconnect(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request, true)) {
        return;
      }
      print_req(request);

      try {
        std::stringstream ss;
        ss << request->content.rdbuf();
        std::string body = ss.str();
        std::string uuid;
        if (!body.empty()) {
          nlohmann::json input_tree = nlohmann::json::parse(body);
          uuid = input_tree.value("uuid", "");
        }

        nlohmann::json output_tree;
        if (uuid.empty()) {
          rtsp_stream::terminate_sessions();
          proc::proc.terminate(false, false);
          output_tree["status"] = true;
        } else {
          output_tree["status"] = nvhttp::find_and_stop_session(uuid, true);
        }
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "Disconnect: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void getConfig(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request)) {
        return;
      }
      print_req(request);

      nlohmann::json output_tree;
      output_tree["status"] = true;
      output_tree["platform"] = SUNSHINE_PLATFORM;
      output_tree["version"] = PROJECT_VERSION;
#ifdef _WIN32
      output_tree["vdisplayStatus"] = static_cast<int>(proc::vDisplayDriverStatus);
#endif
      auto vars = config::parse_config(file_handler::read_file(config::sunshine.config_file.c_str()));
      for (auto &[name, value] : vars) {
        output_tree[name] = value;
      }
      send_response(response, output_tree);
    }

    void saveConfig(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request)) {
        return;
      }
      print_req(request);

      std::stringstream ss;
      ss << request->content.rdbuf();
      try {
        std::stringstream config_stream;
        nlohmann::json input_tree = nlohmann::json::parse(ss);
        for (const auto &[k, v] : input_tree.items()) {
          if (v.is_null() || (v.is_string() && v.get<std::string>().empty())) {
            continue;
          }
          config_stream << k << " = " << (v.is_string() ? v.get<std::string>() : v.dump()) << std::endl;
        }
        file_handler::write_file(config::sunshine.config_file.c_str(), config_stream.str());
        nlohmann::json output_tree {{"status", true}};
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "SaveConfig: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void getLogs(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request)) {
        return;
      }
      print_req(request);

      std::string content = file_handler::read_file(config::sunshine.log_file.c_str());
      SimpleWeb::CaseInsensitiveMultimap headers;
      std::string content_type = "text/plain";
#ifdef _WIN32
      content_type += "; charset=";
      content_type += currentCodePageToCharset();
#endif
      headers.emplace("Content-Type", content_type);
      headers.emplace("Cache-Control", "no-store");
      response->write(SimpleWeb::StatusCode::success_ok, content, headers);
    }

    void getOTP(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request)) {
        return;
      }
      print_req(request);

      try {
        std::stringstream ss;
        ss << request->content.rdbuf();
        nlohmann::json input_tree = nlohmann::json::parse(ss.str());

        std::string passphrase = input_tree.value("passphrase", "");
        if (passphrase.empty()) {
          throw std::runtime_error("Passphrase not provided!");
        }
        if (passphrase.size() < 4) {
          throw std::runtime_error("Passphrase too short!");
        }

        std::string device_name = input_tree.value("deviceName", input_tree.value("device_name", ""));
        std::string otp = nvhttp::request_otp(passphrase, device_name);

        nlohmann::json output_tree {
          {"otp", otp},
          {"pin", otp},
          {"ip", platf::get_local_ip_for_gateway()},
          {"name", config::nvhttp.sunshine_name},
          {"status", true},
          {"message", "OTP created, effective within 3 minutes."},
        };
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "OTP creation failed: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void savePin(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request)) {
        return;
      }
      print_req(request);

      try {
        std::stringstream ss;
        ss << request->content.rdbuf();
        nlohmann::json input_tree = nlohmann::json::parse(ss.str());
        std::string pin = input_tree.value("pin", "");
        std::string name = input_tree.value("name", "");
        nlohmann::json output_tree {{"status", nvhttp::pin(pin, name)}};
        send_response(response, output_tree);
      } catch (std::exception &e) {
        BOOST_LOG(warning) << "SavePin: "sv << e.what();
        bad_request(response, request, e.what());
      }
    }

    void resetDisplayDevicePersistence(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request, true)) {
        return;
      }
      print_req(request);

      nlohmann::json output_tree {{"status", display_device::reset_persistence()}};
      send_response(response, output_tree);
    }

    void quit(resp_http_t response, req_http_t request) {
      if (!authenticate(response, request) || !validate_json_content_type(response, request, true)) {
        return;
      }
      print_req(request);

      BOOST_LOG(info) << "Shutdown requested via loopback control API"sv;
      rtsp_stream::terminate_sessions();
      proc::proc.terminate(false, false);

      nlohmann::json output_tree {{"status", true}};
      send_response(response, output_tree);

      std::thread([]() {
        std::this_thread::sleep_for(100ms);
        lifetime::exit_sunshine(0, true);
      }).detach();
    }
  }  // namespace

  std::string load_core_token() {
    std::string token;
#ifdef _WIN32
    DWORD len = GetEnvironmentVariableA("LINKPULSE_CORE_TOKEN", nullptr, 0);
    if (len > 1) {
      token.resize(len);
      DWORD written = GetEnvironmentVariableA("LINKPULSE_CORE_TOKEN", token.data(), len);
      if (written > 0 && written < len) {
        token.resize(written);
      } else {
        token.clear();
      }
    }
#else
    if (const char *env = std::getenv("LINKPULSE_CORE_TOKEN")) {
      token = env;
    }
#endif
    if (token.size() < MIN_CORE_TOKEN_LEN) {
      return {};
    }
    return token;
  }

  void start() {
    auto shutdown_event = mail::man->event<bool>(mail::shutdown);

    active_core_token = load_core_token();
    if (active_core_token.empty()) {
      BOOST_LOG(fatal) << "LINKPULSE_CORE_TOKEN is missing or too short; shutting down"sv;
      shutdown_event->raise(true);
      return;
    }

    http_server_t server;
    server.default_resource["DELETE"] = [](resp_http_t response, req_http_t request) {
      bad_request(response, request);
    };
    server.default_resource["PATCH"] = [](resp_http_t response, req_http_t request) {
      bad_request(response, request);
    };
    server.default_resource["POST"] = [](resp_http_t response, req_http_t request) {
      bad_request(response, request);
    };
    server.default_resource["PUT"] = [](resp_http_t response, req_http_t request) {
      bad_request(response, request);
    };
    server.default_resource["GET"] = not_found;

    server.resource["^/api/status$"]["GET"] = getStatus;
    server.resource["^/api/pin$"]["POST"] = savePin;
    server.resource["^/api/otp$"]["POST"] = getOTP;
    server.resource["^/api/clients/list$"]["GET"] = getClients;
    server.resource["^/api/clients/update$"]["POST"] = updateClient;
    server.resource["^/api/clients/unpair$"]["POST"] = unpair;
    server.resource["^/api/clients/unpair-all$"]["POST"] = unpairAll;
    server.resource["^/api/clients/disconnect$"]["POST"] = disconnect;
    server.resource["^/api/apps$"]["GET"] = getApps;
    server.resource["^/api/apps/close$"]["POST"] = closeApp;
    server.resource["^/api/config$"]["GET"] = getConfig;
    server.resource["^/api/config$"]["POST"] = saveConfig;
    server.resource["^/api/logs$"]["GET"] = getLogs;
    server.resource["^/api/reset-display-device-persistence$"]["POST"] = resetDisplayDevicePersistence;
    server.resource["^/api/quit$"]["POST"] = quit;

    server.config.reuse_address = false;
    server.config.address = "127.0.0.1";
    server.config.port = 0;

    auto accept_and_run = [&](http_server_t *srv) {
      try {
        srv->start([](unsigned short port) {
          nlohmann::json ready {
            {"scheme", "http"},
            {"port", port},
            {"pid", current_pid()},
            {"http_port", net::map_port(nvhttp::PORT_HTTP)},
            {"https_port", net::map_port(nvhttp::PORT_HTTPS)},
            {"spki_sha256", http::cert_spki_sha256},
          };
          logging::log_flush();
          std::string ready_line = "LINKPULSE_CORE_READY " + ready.dump() + "\n";
          std::fwrite(ready_line.data(), 1, ready_line.size(), stdout);
          std::fflush(stdout);
          BOOST_LOG(info) << "Control API listening on [http://127.0.0.1:"sv << port << "]"sv;
        });
      } catch (boost::system::system_error &err) {
        if (shutdown_event->peek()) {
          return;
        }
        BOOST_LOG(fatal) << "Couldn't start Control API server on 127.0.0.1:0: "sv << err.what();
        shutdown_event->raise(true);
        return;
      }
    };
    std::thread tcp {accept_and_run, &server};

    shutdown_event->view();

    server.stop();
    tcp.join();
  }
}  // namespace confighttp
