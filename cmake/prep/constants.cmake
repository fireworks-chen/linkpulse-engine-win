# source assets will be installed from this directory
set(SUNSHINE_SOURCE_ASSETS_DIR "${CMAKE_SOURCE_DIR}/src_assets")

# system tray is disabled for headless builds unless explicitly enabled
if(SUNSHINE_ENABLE_TRAY)
    set(SUNSHINE_TRAY 1)
else()
    set(SUNSHINE_TRAY 0)
endif()
