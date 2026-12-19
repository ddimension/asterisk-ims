# SPDX-License-Identifier: GPL-2.0-only
# ims-netd: the root helper that owns a line's network (netns, XFRM
# interface, sec-agree SAs) and talks netlink directly.

add_library(imsnet STATIC
	src/nl.c
	src/netns.c
	src/rtnl.c
	src/xfrm.c
	src/secagree.c
)
target_include_directories(imsnet PUBLIC src)

# Tests against the real kernel: root in a user + mount namespace of their
# own (unshare -rnm), so they need no privileges and touch nothing of the
# host. Exit 77 = skipped (no unprivileged user namespaces).
find_program(UNSHARE unshare REQUIRED)

add_executable(nstest_xnetns tests/nstest_xnetns.c)
target_link_libraries(nstest_xnetns imsnet)
add_test(NAME nstest_xnetns
	COMMAND ${UNSHARE} -rnm --propagation private
		$<TARGET_FILE:nstest_xnetns> ${CMAKE_CURRENT_BINARY_DIR}/netns)
set_tests_properties(nstest_xnetns PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)

add_executable(nstest_secagree6 tests/nstest_secagree6.c)
target_link_libraries(nstest_secagree6 imsnet)
add_test(NAME nstest_secagree6
	COMMAND ${UNSHARE} -rnm --propagation private
		$<TARGET_FILE:nstest_secagree6> ${CMAKE_CURRENT_BINARY_DIR}/netns6)
set_tests_properties(nstest_secagree6 PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)

add_executable(conf_layers tests/conf_layers.c src/conf.c)
target_include_directories(conf_layers PRIVATE src)
add_test(NAME conf_layers COMMAND conf_layers)

add_executable(nstest_flushra tests/nstest_flushra.c)
target_link_libraries(nstest_flushra imsnet)
add_test(NAME nstest_flushra
	COMMAND ${UNSHARE} -rn $<TARGET_FILE:nstest_flushra>)
set_tests_properties(nstest_flushra PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

# The daemon and its control client.
find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)

add_library(imscard STATIC
	src/card.c
	src/card_wwand.c
	src/card_rsim.c
	src/conf.c
	src/tunnel.c
	src/vici.c
)
target_include_directories(imscard PUBLIC src)
target_link_libraries(imscard PUBLIC imsnet PkgConfig::CURL PkgConfig::JSONC PkgConfig::OPENSSL)

add_executable(ims-netd src/ims-netd.c)
target_link_libraries(ims-netd imscard imsnet)

add_executable(ims-netctl src/ims-netctl.c)

# The card path end to end: ims-netctl -> ims-netd -> a stand-in rpcd over
# HTTPS (Python, a self-signed certificate made for the run).
find_program(PYTHON3 python3 REQUIRED)
find_program(OPENSSL_BIN openssl REQUIRED)
add_test(NAME card_wwand
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/card-wwand-test.sh
		$<TARGET_FILE:ims-netd> $<TARGET_FILE:ims-netctl>
		${CMAKE_CURRENT_SOURCE_DIR}/tests/fake_rpcd.py ${CMAKE_CURRENT_BINARY_DIR}/card-wwand)
set_tests_properties(card_wwand PROPERTIES TIMEOUT 60)

add_test(NAME card_rsim
	COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/card-rsim-test.sh
		$<TARGET_FILE:ims-netd> $<TARGET_FILE:ims-netctl>
		${CMAKE_CURRENT_SOURCE_DIR}/tests/fake_rsim_card.py ${CMAKE_CURRENT_BINARY_DIR}/card-rsim)
set_tests_properties(card_rsim PROPERTIES TIMEOUT 60)

include(GNUInstallDirs)
install(TARGETS ims-netd ims-netctl RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})
