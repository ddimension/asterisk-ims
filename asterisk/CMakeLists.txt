# SPDX-License-Identifier: GPL-2.0-only
# res_pjsip_ims: the Asterisk module, out of tree against asterisk-dev and
# asterisk-dev-pjproject (asterisk-debian: the headers of the bundled
# pjproject with patch 9998, sock_create() for the TCP transport).

find_package(PkgConfig REQUIRED)
pkg_check_modules(ASTPJ REQUIRED IMPORTED_TARGET asterisk-pjproject)
find_path(ASTERISK_INCLUDE asterisk.h REQUIRED)
set(AST_MODDIR "${CMAKE_INSTALL_LIBDIR}/asterisk/modules" CACHE PATH
	"where Asterisk loads its modules from")

add_library(res_pjsip_ims MODULE res_pjsip_ims.c sms_pdu.c)
set_target_properties(res_pjsip_ims PROPERTIES PREFIX "")
target_include_directories(res_pjsip_ims PRIVATE ${ASTERISK_INCLUDE})
target_link_libraries(res_pjsip_ims PRIVATE PkgConfig::ASTPJ)
target_compile_definitions(res_pjsip_ims PRIVATE
	_GNU_SOURCE AST_MODULE="res_pjsip_ims" AST_MODULE_SELF_SYM=__internal_res_pjsip_ims_self)
# Asterisk's headers do not pass -Wextra -Wshadow cleanly
target_compile_options(res_pjsip_ims PRIVATE -Wno-unused-parameter -Wno-sign-compare
	-Wno-shadow -Wno-missing-field-initializers -Wno-format-nonliteral)
install(TARGETS res_pjsip_ims LIBRARY DESTINATION ${AST_MODDIR})

# CI only, not installed: what res_pjsip_ims' RTP swap assumes of this
# Asterisk (.github/ci/rtp-guard.sh)
add_library(test_ims_rtpguard MODULE EXCLUDE_FROM_ALL tests/test_ims_rtpguard.c)
set_target_properties(test_ims_rtpguard PROPERTIES PREFIX "")
target_include_directories(test_ims_rtpguard PRIVATE ${ASTERISK_INCLUDE})
target_link_libraries(test_ims_rtpguard PRIVATE PkgConfig::ASTPJ)
target_compile_definitions(test_ims_rtpguard PRIVATE
	_GNU_SOURCE AST_MODULE="test_ims_rtpguard" AST_MODULE_SELF_SYM=__internal_test_ims_rtpguard_self)
target_compile_options(test_ims_rtpguard PRIVATE -Wno-unused-parameter -Wno-sign-compare
	-Wno-shadow -Wno-missing-field-initializers -Wno-format-nonliteral)

# the SMS PDUs, without Asterisk
add_executable(sms_pdu_test tests/sms_pdu_test.c sms_pdu.c)
target_include_directories(sms_pdu_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME sms_pdu COMMAND sms_pdu_test)
install(FILES configs/res_pjsip_ims.conf.sample configs/pjsip_ims.conf.sample
	DESTINATION ${CMAKE_INSTALL_DATADIR}/asterisk-ims)
