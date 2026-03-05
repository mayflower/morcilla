PHP_ARG_ENABLE([morcilla],
  [whether to enable morcilla crash oracle],
  [AS_HELP_STRING([--enable-morcilla],
    [Enable morcilla crash oracle for grey-box security scanning])],
  [no])

if test "$PHP_MORCILLA" != "no"; then
  AC_DEFINE([HAVE_MORCILLA], [1],
    [Define to 1 if the PHP extension 'morcilla' is available.])
  PHP_NEW_EXTENSION([morcilla], [morcilla.c], [$ext_shared])
fi
