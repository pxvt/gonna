// Regenerate artifacts.json after editing GonnaHost.sol:  npm i solc@0.8 && node compile.js
const solc = require('solc'), fs = require('fs'), path = require('path');
const input = {
  language: 'Solidity',
  sources: { 'GonnaHost.sol': { content: fs.readFileSync(path.join(__dirname, 'GonnaHost.sol'), 'utf8') } },
  settings: { evmVersion: 'paris', optimizer: { enabled: true }, outputSelection: { '*': { '*': ['evm.bytecode.object'] } } },
};
const out = JSON.parse(solc.compile(JSON.stringify(input)));
for (const e of out.errors || []) console.error(e.formattedMessage);
const contracts = out.contracts['GonnaHost.sol'];
const result = {};
for (const n of ['IdentityRegistry', 'RevocationList', 'EvidenceLog', 'PolicyContract']) result[n] = '0x' + contracts[n].evm.bytecode.object;
fs.writeFileSync(path.join(__dirname, 'artifacts.json'), JSON.stringify(result, null, 1) + '\n');
