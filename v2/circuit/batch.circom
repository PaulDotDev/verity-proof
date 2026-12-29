pragma circom 2.1.6;
include "./generated/poseidon_bls12381.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";
// This statement proves a SUM threshold over ordered, issuer-committed values.
// Explicit bit bounds prevent finite field wraparound and comparator ambiguity.
template Batch32() {
  signal input root;
  signal input scope;
  signal input n;
  signal input threshold;
  signal input meets;
  signal input salt;
  signal input values[32];
  component countBits = Num2Bits(6); countBits.in <== n;
  component countUpper = LessThan(6); countUpper.in[0] <== n; countUpper.in[1] <== 33; countUpper.out === 1;
  component countLower = LessThan(6); countLower.in[0] <== 0; countLower.in[1] <== n; countLower.out === 1;
  component threshBits = Num2Bits(37); threshBits.in <== threshold;
  // salt is sampled as a 128-bit CSPRNG integer off-circuit.
  component saltBits = Num2Bits(128); saltBits.in <== salt;
  component active[32];
  component bounds[32];
  signal totals[33]; totals[0] <== 0;
  for(var i=0; i<32; i++) {
    bounds[i] = Num2Bits(32); bounds[i].in <== values[i];
    active[i] = LessThan(6); active[i].in[0] <== i; active[i].in[1] <== n;
    values[i] * (1-active[i].out) === 0;
    totals[i+1] <== totals[i]+values[i];
  }
  component totalBits = Num2Bits(37); totalBits.in <== totals[32];
  component lt = LessThan(37); lt.in[0] <== totals[32]; lt.in[1] <== threshold;
  meets === 1-lt.out;
  component init = Poseidon(3);
  init.inputs[0] <== salt; init.inputs[1] <== scope; init.inputs[2] <== n;
  signal accumulator[5]; accumulator[0] <== init.out;
  component blocks[4];
  for(var g=0;g<4;g++) {
    blocks[g] = Poseidon(9);
    blocks[g].inputs[0] <== accumulator[g];
    for(var j=0;j<8;j++) { blocks[g].inputs[j+1] <== values[g*8+j]; }
    accumulator[g+1] <== blocks[g].out;
  }
  root === accumulator[4];
}
component main {public [root,scope,n,threshold,meets]} = Batch32();
