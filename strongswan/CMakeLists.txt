# SPDX-License-Identifier: GPL-2.0-or-later
# The charon plugins of asterisk-ims, as loadable modules for Debian's
# strongSwan (package strongswan-ims-plugins):
#
#   libstrongswan-ims-pcscf.so  P-CSCF addresses (RFC 7651) requested for our
#                               connections and published for ims-netd as a
#                               state file per IKE_SA (ours; in place of
#                               strongSwan's p-cscf, which only logs them and
#                               which Debian does not build)
#   libstrongswan-ext-aka.so    EAP-AKA card backed by an external program
#   libstrongswan-epdg-idr.so   accepts the ePDG's own IDr (both: wwand-ims
#                               src/strongswan, copied to wwand-ims/)
#
# STRONGSWAN_SRC: a strongSwan source tree configured with Debian's flags
# (config.h at its top; libsimaka built in it), see docs/spike.md 0.3.
#
#   cmake -S strongswan -B build-sw -DSTRONGSWAN_SRC=.../strongswan-6.0.1

cmake_minimum_required(VERSION 3.25)
project(asterisk-ims-strongswan C)

set(STRONGSWAN_SRC "" CACHE PATH "configured strongSwan source tree")
set(WWAND_IMS_STRONGSWAN_SRC "${CMAKE_CURRENT_SOURCE_DIR}/wwand-ims" CACHE PATH "wwand-ims src/strongswan (ext_aka, epdg_idr; a copy in wwand-ims/); empty = skip them")
set(STRONGSWAN_PLUGIN_DIR "/usr/lib/ipsec/plugins" CACHE PATH "install directory of the plugins")
set(STRONGSWAN_RPATH "/usr/lib/ipsec" CACHE STRING "run-time path of libsimaka (Debian's)")

if(NOT EXISTS "${STRONGSWAN_SRC}/config.h" OR NOT EXISTS "${STRONGSWAN_SRC}/src/libcharon/daemon.h")
	message(FATAL_ERROR "STRONGSWAN_SRC (${STRONGSWAN_SRC}) is no configured strongSwan tree")
endif()

set(SW_INCLUDES "${STRONGSWAN_SRC}" "${STRONGSWAN_SRC}/src/libstrongswan"
	"${STRONGSWAN_SRC}/src/libcharon" "${STRONGSWAN_SRC}/src/libsimaka")
# strongSwan's printf hooks (%H, %Y, ...) are unknown to -Wformat; config.h
# first, then the compat layer for plugins written for 6.0.7
# (SHELL: keeps the two -include pairs; CMake would fold repeated options)
set(SW_FLAGS "SHELL:-include ${STRONGSWAN_SRC}/config.h"
	"SHELL:-include ${CMAKE_CURRENT_SOURCE_DIR}/sw_compat.h"
	-Wall -Wno-format -Wno-format-security -Wno-pointer-sign)

function(sw_plugin name)
	string(REPLACE "_" "-" dash "${name}")
	add_library(${name} MODULE ${ARGN})
	set_target_properties(${name} PROPERTIES
		PREFIX "libstrongswan-" OUTPUT_NAME "${dash}"
		C_VISIBILITY_PRESET default
		INSTALL_RPATH "${STRONGSWAN_RPATH}" BUILD_WITH_INSTALL_RPATH ON)
	target_include_directories(${name} PRIVATE ${SW_INCLUDES})
	target_compile_options(${name} PRIVATE ${SW_FLAGS})
	install(TARGETS ${name} LIBRARY DESTINATION "${STRONGSWAN_PLUGIN_DIR}")
endfunction()

sw_plugin(ims_pcscf ims_pcscf/ims_pcscf_plugin.c)

if(WWAND_IMS_STRONGSWAN_SRC)
	find_library(SIMAKA_LIB NAMES simaka PATHS "${STRONGSWAN_SRC}/src/libsimaka/.libs" NO_DEFAULT_PATH)
	if(NOT SIMAKA_LIB)
		message(FATAL_ERROR "libsimaka not built in ${STRONGSWAN_SRC}")
	endif()
	set(W "${WWAND_IMS_STRONGSWAN_SRC}")
	sw_plugin(ext_aka "${W}/ext_aka/ext_aka_plugin.c" "${W}/ext_aka/ext_aka_card.c")
	target_include_directories(ext_aka PRIVATE "${W}/ext_aka")
	target_link_libraries(ext_aka PRIVATE "${SIMAKA_LIB}")
	sw_plugin(epdg_idr "${W}/epdg_idr/epdg_idr_plugin.c")
	target_include_directories(epdg_idr PRIVATE "${W}/epdg_idr")
endif()
