# exports

a simple fast tool to dump dll exports and save them as json

## usage

```
exports.exe <dll_name>
```

## example

```
exports.exe kernel32.dll
```

this will create a file called `kernel32_exports.json` with all exported functions, their addresses, hashes, and other info.

## what it does

- loads the specified dll
- extracts all exported functions
- calculates function hashes (dbj2)
- gets memory addresses (both virtual and absolute)
- saves everything to a json file

## requirements

- windows x64
- the dll must be in your system path to use "<name.dll>" format, if it's external provide the full path seperated with double \\ 
- all dll dependencies must be available

## output format

the json file contains:
- dll name and module base address
- timestamp of when the dump was created
- export count
- list of all exports with name, hash, addresses, ordinal, and forward info
