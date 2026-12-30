# The pinned nim-boringssl sources require the C++ linker.
when defined(macosx):
  switch("clang.linkerexe", "clang++")
elif defined(linux):
  switch("gcc.linkerexe", "g++")
