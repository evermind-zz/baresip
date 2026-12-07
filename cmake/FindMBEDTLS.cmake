# Find mbedTLS.
#
# libre's installed re-config.cmake calls find_package(MBEDTLS), but libre does
# not install the FindMBEDTLS.cmake that its own build used. A consumer tree
# (such as baresip) therefore needs this module for the libraries to end up in
# RE_LIBS instead of being silently dropped.

find_path(MBEDTLS_INCLUDE_DIR
  NAMES mbedtls/ssl.h mbedtls/md.h mbedtls/md5.h mbedtls/error.h
        mbedtls/sha1.h mbedtls/sha256.h
)

find_library(MBEDTLS_LIBRARY NAMES mbedtls)
find_library(MBEDX509_LIBRARY NAMES mbedx509)
find_library(MBEDCRYPTO_LIBRARY NAMES mbedcrypto)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(MBEDTLS DEFAULT_MSG
    MBEDTLS_INCLUDE_DIR MBEDTLS_LIBRARY MBEDX509_LIBRARY MBEDCRYPTO_LIBRARY)

if(MBEDTLS_FOUND)
  set(MBEDTLS_INCLUDE_DIRS ${MBEDTLS_INCLUDE_DIR})
  set(MBEDTLS_LIBRARIES
      ${MBEDTLS_LIBRARY} ${MBEDX509_LIBRARY} ${MBEDCRYPTO_LIBRARY})
else()
  set(MBEDTLS_INCLUDE_DIRS "")
  set(MBEDTLS_LIBRARIES "")
endif()

mark_as_advanced(MBEDTLS_INCLUDE_DIR MBEDTLS_LIBRARY
                 MBEDX509_LIBRARY MBEDCRYPTO_LIBRARY)
