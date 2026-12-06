"use strict";
// Command cheat-sheets keyed by topic: auditing hosts and sites you own. Pure data;
// darknode.js (cheats command, interactive menu, and --help) reads the topic keys
// and lines. Scanning a host other than this machine needs proof of ownership
// (darknode verify <domain>).
const CHEATS = { __proto__: null,
  "nmap": ["nmap -sV -sC -oN scan.txt TARGET", "nmap -p- --min-rate 5000 -T4 TARGET", "nmap --script vuln TARGET"],
  "web": ["gobuster dir -u http://TARGET -w common.txt", "ffuf -u http://TARGET/FUZZ -w list.txt"],
};
function cheatTopics() { return Object.keys(CHEATS); }
module.exports = { CHEATS, cheatTopics };
