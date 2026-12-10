import json, os, shlex, subprocess, sys
# scripts/fex/runner/build.py OUT: dkl-amd64 into OUT/Bin, OUT FEX's build (scripts/build-fex.sh)
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
out = sys.argv[1]
cc = json.load(open(f'{out}/compile_commands.json'))
cmd = next(e['command'] for e in cc if e['file'].endswith('FEXInterpreter.cpp'))
args = shlex.split(cmd)
# drop -o X and -c FILE, the dependency flags
a, skip = [], 0
for i, x in enumerate(args):
    if skip: skip -= 1; continue
    if x in ('-o', '-c', '-MF', '-MT'): skip = 1; continue
    if x in ('-MD',): continue
    a.append(x)
src = f'{root}/scripts/fex/runner/runner.cpp'
obj = f'{out}/runner.o'
subprocess.run(a + ['-c', src, '-o', obj], check=True, cwd=out)
libs = ['FEXCore/Source/libFEXCore.a', 'Source/Common/libCommon.a', 'FEXCore/Source/libJemallocLibs.a', 'Source/Tools/CommonTools/libCommonTools.a',
        'External/fmt/libfmt.a', 'External/rpmalloc/librpmalloc.a', 'FEXCore/Source/libFEXCore.a', 'Source/Common/libCommon.a',
        'External/tiny-json/libtiny-json.a', 'FEXCore/Source/libFEXCore_Base.a', 'External/fmt/libfmt.a', 'External/xxhash/cmake_unofficial/libxxhash.a',
        'External/cephes/libcephes_128bit.a', 'External/SoftFloat-3e/libsoftfloat_3e.a']
link = [args[0], args[1], '--target=aarch64-linux-musl', '-O3', '-fPIE', '-static-pie', '-Wl,-z,stack-size=8388608', '-stdlib=libc++', '-lc++abi',
        '-Xlinker', '--gc-sections', '-Xlinker', '--strip-all', obj] + libs + ['-o', f'{out}/Bin/dkl-amd64']
subprocess.run(link, check=True, cwd=out)
print(f'{out}/Bin/dkl-amd64')
