{ runCommand, llvmPackages, linuxHeaders, libbpf }:
runCommand "steer.o" { nativeBuildInputs = [ llvmPackages.clang-unwrapped ]; } ''
  clang -O2 -g -Wall -target bpf -I${linuxHeaders}/include -I${libbpf}/include -c ${./steer.c} -o $out
''
