# Runs the example commands from the README and saves what they print.
mkdir -p out/demo
(leakstop hide examples/ticket.txt) > out/demo/0.out 2> out/demo/0.err || true
(leakstop scan examples/app) > out/demo/1.out 2> out/demo/1.err || true
(echo 'Call Ann at +49 30 1234567' | leakstop hide) > out/demo/2.out 2> out/demo/2.err || true
