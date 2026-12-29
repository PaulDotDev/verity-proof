// Derive the BLS12-381 Circom Poseidon constants from the pinned upstream package.
// Use the circomlib template unchanged except for the constants include name.
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import constants from '../node_modules/circomlibjs/src/poseidon_constants_opt_bls12381.js';
mkdirSync('circuit/generated',{recursive:true});
const tpl=readFileSync('node_modules/circomlib/circuits/poseidon.circom','utf8').replace('include "./poseidon_constants.circom";','include "./poseidon_constants_bls12381.circom";');
writeFileSync('circuit/generated/poseidon_bls12381.circom',tpl);
let code='pragma circom 2.0.0;\n';
for(const k of ['C','M','P','S']){
 code+='function POSEIDON_'+k+'(t) {\n';
 for(const t of [4,10])code+=' if(t=='+t+') { return '+JSON.stringify(constants[k][t-2]).replaceAll('"','')+'; }\n';
 code+=' assert(0); return '+(['M','P'].includes(k)?'[[0]]':'[0]')+';\n}\n';
}
writeFileSync('circuit/generated/poseidon_constants_bls12381.circom',code);
