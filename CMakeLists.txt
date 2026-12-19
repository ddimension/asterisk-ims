# SPDX-License-Identifier: GPL-2.0-only
cmake_minimum_required(VERSION 3.25)
project(asterisk-ims C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Wshadow -Wformat=2)
# optimisation and FORTIFY: from the build type (default RelWithDebInfo) or,
# in the Debian package, from dpkg's flags
if(NOT CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
option(IMS_WERROR "Treat warnings as errors" ON)
if(IMS_WERROR)
	add_compile_options(-Werror)
endif()

include(GNUInstallDirs)
enable_testing()
add_subdirectory(ims-netd)
option(IMS_ASTERISK "Build the Asterisk module (needs asterisk-dev-pjproject)" ON)
if(IMS_ASTERISK)
	add_subdirectory(asterisk)
endif()
