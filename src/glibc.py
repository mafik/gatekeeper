import make
import build
import build_variant
import fs_utils
import os
import shutil
import src
import subprocess
from functools import partial

# The purpose of this module is to set up an instance of C & C++ libraries
# that is isolated from the build OS. This allows us to control the ABI
# of the standard libraries.

# The libraries are installed in the prefix directory for the build type.

GLIBC_VERSION = '2.39'
GLIBC_STUB = f'glibc-{GLIBC_VERSION}'
GLIBC_FNAME = f'{GLIBC_STUB}.tar.xz'
GLIBC_URL = f'https://ftp.gnu.org/gnu/glibc/{GLIBC_FNAME}'
GLIBC_TAR = fs_utils.build_dir / GLIBC_FNAME
GLIBC_ROOT = fs_utils.build_dir / GLIBC_STUB

GCC_STUB = 'gcc-13.3.0'
GCC_FNAME = f'{GCC_STUB}.tar.xz'
GCC_URL = f'https://ftp.gnu.org/gnu/gcc/{GCC_STUB}/{GCC_FNAME}'
GCC_TAR = fs_utils.build_dir / GCC_FNAME
GCC_ROOT = fs_utils.build_dir / GCC_STUB

TRIPLE = build.TRIPLE

GLIBC_CONFIGURE_OPTS = [
  '--disable-default-pie',
  '--disable-profile',
  '--enable-static-ns',
  '--disable-timezone-tools',
  '--enable-bind-now',
  f'--host={TRIPLE}',
  '--disable-werror',
  '--disable-mathvec',
  '--without-selinux'
]

BAD_CFLAGS = ['-fcolor-diagnostics', '-flto', '-Wno-vla-extension', '--gcc-toolchain', '--gcc-install-dir', '--warning-suppression-mappings', '-Wno-c99-designator']

env = os.environ.copy()
env['CC'] = 'gcc'
env['CXX'] = 'g++'

LIBC_A = build.PREFIX / 'lib' / 'libc.a'
LIBSTDCXX_A = build.PREFIX / 'lib' / 'libstdc++.a'
GCC_INSTALL_DIR = build.PREFIX / 'lib' / 'gcc' / TRIPLE / GCC_STUB.removeprefix('gcc-').split('.')[0]
LD_SO = build.PREFIX / 'lib' / 'ld-linux-x86-64.so.2'

# Third-party libraries get linked into our binary, so build them with our libc & libstdc++.
# Their tools (llvm-tblgen, llvm-config) run during the build, so they need our loader too.
#
# Our libc headers must come after libstdc++'s (which #include_next them). --gcc-install-dir
# already puts them there (via PREFIX/TRIPLE), so don't add PREFIX/include as -isystem - clang
# would keep that earlier copy. Imported targets (e.g. ZLIB::ZLIB) add it as -I, which clang drops.
for name in ['zlib', 'zstd', 'fmt', 'llvm']:
  ext = src.load_extension(name).hook
  ext.ConfigureDependsOn(LIBC_A, LIBSTDCXX_A)
  cflags = f'--gcc-install-dir={GCC_INSTALL_DIR}'
  ldflags = f'--gcc-install-dir={GCC_INSTALL_DIR} -L{build.PREFIX}/lib'
  ext.ConfigureOptions(
    CMAKE_C_FLAGS=cflags,
    CMAKE_CXX_FLAGS=cflags,
    CMAKE_NO_SYSTEM_FROM_IMPORTED='ON',
    CMAKE_EXE_LINKER_FLAGS=f'{ldflags} -Wl,--dynamic-linker={LD_SO}',
    CMAKE_SHARED_LINKER_FLAGS=ldflags,
    CMAKE_INSTALL_RPATH=f'{build.PREFIX}/lib',
    CMAKE_BUILD_WITH_INSTALL_RPATH='ON')

# build.py only adds --gcc-install-dir if our GCC already exists when run.py starts.
if f'--gcc-install-dir={GCC_INSTALL_DIR}' not in build.compile_args:
  build.compile_args.append(f'--gcc-install-dir={GCC_INSTALL_DIR}')
  build.link_args.append(f'--gcc-install-dir={GCC_INSTALL_DIR}')


def hook_final(srcs, objs, bins, recipe):
  '''Make all compile & link steps depend on the locally-built libc and libstdc++.'''
  lib_paths = {str(LIBC_A), str(LIBSTDCXX_A)}
  for step in recipe.steps:
    if step.desc.startswith(('Compiling ', 'Linking ')):
      step.inputs.update(lib_paths)


def hook_recipe(recipe):
  # Download
  recipe.add_step(
      partial(make.Popen, ['curl', '-L', GLIBC_URL, '-o', GLIBC_TAR]),
      outputs=[GLIBC_TAR],
      inputs=[],
      desc = f'Downloading {GLIBC_STUB}',
      shortcut=f'download {GLIBC_STUB}')
  # Extract
  recipe.add_step(
      partial(make.Popen, ['tar', 'xaf', GLIBC_TAR, '-C', fs_utils.build_dir]),
      outputs=[GLIBC_ROOT],
      inputs=[GLIBC_TAR],
      desc = f'Extracting {GLIBC_STUB}',
      shortcut=f'extract {GLIBC_STUB}')

  # Download GCC
  recipe.add_step(
    partial(make.Popen, ['curl', '-L', GCC_URL, '-o', GCC_TAR]),
    outputs=[GCC_TAR],
    inputs=[],
    desc='Downloading GCC',
    shortcut='download gcc')
  
  # Extract GCC
  recipe.add_step(
    partial(make.Popen, ['tar', 'xaf', GCC_TAR, '-C', fs_utils.build_dir]),
    outputs=[GCC_ROOT],
    inputs=[GCC_TAR],
    desc='Extracting GCC',
    shortcut='extract gcc')

  GLIBC_OBJDIR = GLIBC_ROOT / 'build' / build_variant.name
  PREFIX = build.PREFIX

  CFLAGS = build.CFLAGS()
  for bad_flag in BAD_CFLAGS:
    CFLAGS = list(filter(lambda x: not x.startswith(bad_flag), CFLAGS))
  CFLAGS += ['-fno-signaling-nans']

  # glibc cannot be compiled without optimization
  if '-O0' in CFLAGS:
    CFLAGS.remove('-O0')
    CFLAGS += ['-O1']

  # libtool reads -static as "build only non-PIC objects", which breaks libstdc++.so.
  GCC_CXXFLAGS = ' '.join(f for f in CFLAGS if f != '-static').replace('-I ', '-I')
  CFLAGS = ' '.join(CFLAGS).replace('-I ', '-I')


  linux_headers = ['asm', 'asm-generic', 'drm', 'linux', 'misc', 'mtd', 'rdma', 'scsi', 'sound', 'video', 'xen']
  linux_headers_outputs = [PREFIX / 'include' / x for x in linux_headers]

  def setup_linux_headers(prefix=PREFIX):
    (prefix / 'include').mkdir(parents=True, exist_ok=True)
    for header in linux_headers:
      shutil.copytree(f'/usr/include/{header}', f'{prefix / "include" / header}', dirs_exist_ok=True)

  recipe.add_step(
    setup_linux_headers,
    inputs=[],
    outputs=linux_headers_outputs,
    desc=f'Setting up Linux headers for the {build_variant.name} build',
    shortcut=f'install linux-headers')

  recipe.add_step(
      partial(make.Popen, ['mkdir', '-p', GLIBC_OBJDIR]),
      outputs=[GLIBC_OBJDIR],
      inputs=[GLIBC_ROOT],
      desc=f'Making build directory {GLIBC_OBJDIR}',
      shortcut=f'mkdir {GLIBC_STUB}')

  recipe.add_step(
    partial(make.Popen, [(GLIBC_ROOT / 'configure').absolute(), f'CFLAGS={CFLAGS}', '--prefix', PREFIX, f'--with-headers={PREFIX}/include'] + GLIBC_CONFIGURE_OPTS, env=env, cwd=GLIBC_OBJDIR),
    inputs=[GLIBC_ROOT, GLIBC_OBJDIR] + linux_headers_outputs,
    outputs=[GLIBC_OBJDIR / 'Makefile'],
    desc=f'Configuring {GLIBC_STUB}',
    shortcut=f'configure {GLIBC_STUB}')

  recipe.add_step(
    partial(make.Popen, ['make', 'install'], cwd=GLIBC_OBJDIR),
    inputs=[GLIBC_OBJDIR / 'Makefile'],
    outputs=[PREFIX / 'lib' / 'libc.a', PREFIX / 'lib' / 'libc.so'],
    desc=f'Making {GLIBC_STUB}',
    shortcut=f'make {GLIBC_STUB}')

  GCC_OBJDIR = GCC_ROOT / 'build' / build_variant.name

  recipe.add_step(
      partial(make.Popen, ['mkdir', '-p', GCC_OBJDIR]),
      outputs=[GCC_OBJDIR],
      inputs=[GCC_ROOT],
      desc=f'Making build directory for gcc',
      shortcut=f'mkdir gcc')

  def configure_gcc(prefix=PREFIX, gcc_objdir=GCC_OBJDIR):
    rpaths = [
      f'{prefix}/lib',
      # TODO: get those from /etc/ld.so.conf
      # They're needed because for some reason building GCC requires a C++ standard library
      '/usr/lib64',
      '/usr/local/lib64',
      '/usr/lib',
      '/usr/local/lib',
      '/usr/lib/gcc/x86_64-pc-linux-gnu/13/',
      '/usr/lib/x86_64-linux-gnu/'
    ]
    LDFLAGS = ' '.join(f'-Wl,--rpath={x}' for x in rpaths)
    LDFLAGS += f' -Wl,--dynamic-linker={prefix}/lib/ld-linux-x86-64.so.2'
    LDFLAGS += ' -static-libstdc++ -static-libgcc'

    GCC_CONFIGURE_OPTS = [
        '--enable-default-ssp',
        '--enable-languages=c,c++',
        '--enable-libstdcxx-time',
        '--enable-lto',
        '--enable-threads=posix',
        '--enable-shared',
        '--enable-__cxa_atexit',
        f'--enable-cxx-flags={GCC_CXXFLAGS}',
        '--disable-bootstrap',
        '--disable-cet',
        '--disable-default-pie',
        '--disable-dependency-tracking',
        '--disable-fixed-point',
        '--disable-fixincludes',
        '--disable-libada',
        '--disable-libstdcxx-pch',
        '--disable-libquadmath',
        '--disable-libsanitizer',
        '--disable-libvtv',
        '--disable-multilib',
        '--disable-nls',
        '--disable-werror',
        '--disable-valgrind-annotations',
        '--disable-vtable-verify',
        '--with-pkgversion=Gatekeeper',
        '--with-gcc-major-version-only',
        f'--with-toolexeclibdir={prefix}/lib',
        f'--with-glibc-version={GLIBC_VERSION}',
        f'--with-native-system-header-dir={prefix}/include',
        f'--with-stage1-ldflags={LDFLAGS}',
    ]

    # Put the libraries in PREFIX/lib instead of PREFIX/lib64
    subprocess.run(['sed', '-e', '/m64=/s/lib64/lib/', '-i.orig', 'gcc/config/i386/t-linux64'], cwd=GCC_ROOT)
    if not (prefix / TRIPLE).exists():
      os.symlink(f'{prefix}', f'{prefix}/{TRIPLE}')

    # GCC 16+ defaults to C++20, which GCC 13's sources (libcody) don't compile with.
    gcc_env = env | {'CXX': 'g++ -std=gnu++17'}
    return make.Popen([(GCC_ROOT / 'configure').absolute(), '--prefix', prefix] + GCC_CONFIGURE_OPTS, env=gcc_env, cwd=gcc_objdir)

  recipe.add_step(
      configure_gcc,
      outputs=[GCC_OBJDIR / 'Makefile'],
      inputs=[GCC_ROOT, GCC_OBJDIR, PREFIX / 'lib' / 'libc.a', PREFIX / 'lib' / 'libc.so'],
      desc=f'Configuring gcc',
      shortcut=f'configure gcc')

  recipe.add_step(
      partial(make.Popen, ['make', '-j8'], cwd=GCC_OBJDIR),
      inputs=[GCC_OBJDIR / 'Makefile'],
      outputs=[
        GCC_OBJDIR / TRIPLE / 'libstdc++-v3' / 'src' / '.libs' / 'libstdc++.a',
        GCC_OBJDIR / TRIPLE / 'libstdc++-v3' / 'src' / '.libs' / 'libstdc++.so'],
      desc=f'Making gcc',
      shortcut=f'make gcc')

  recipe.add_step(
      partial(make.Popen, ['make', 'install'], cwd=GCC_OBJDIR),
      inputs=[
        GCC_OBJDIR / TRIPLE / 'libstdc++-v3' / 'src' / '.libs' / 'libstdc++.a',
        GCC_OBJDIR / TRIPLE / 'libstdc++-v3' / 'src' / '.libs' / 'libstdc++.so'],
      outputs=[
        PREFIX / 'lib' / 'libstdc++.a',
        PREFIX / 'lib' / 'libstdc++.so'],
      desc=f'Installing gcc',
      shortcut=f'gcc')
