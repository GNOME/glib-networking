subdir('base')

# The GIO module built for each backend, so the tests can depend on it.
backend_modules = {}

if gnutls_dep.found()
  subdir('gnutls')
endif

if backends.contains('openssl')
  if ['darwin', 'ios'].contains(host_system)
    security_dep = dependency('appleframeworks', modules : ['Security'])
  elif ['windows'].contains(host_system)
    crypt32_dep = cc.find_library('crypt32')
  endif

  subdir('openssl')
endif

if get_option('tests')
  subdir('tests')
endif
