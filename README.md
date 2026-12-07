# ox
A tool that let you switch between Telegram accounts

# Install
```bash
$ git clone https://github.com/elz7/ox.git
$ cd ox
$ go install .
```

# Usage
```
Usage
	ox [arguments] [file]
		A tool that encrypts and renames the current tdata directory,
		replacing it with the contents of the specified archive.
Arguments
	--alg, -a		The cipher algorithm, accepts: aes128, aes256 (default: aes128)
	--out, -o		Output name for the current tdata directory
				(default: tdata + account metadata)
	--check, -c		Only check accounts in the current tdata directory
	--encrypt, -e		Encrypt and delete the current tdata directory
	--decrypt, -d		Decrypt the specified archive back into tdata
```

# Use Case
Go to ***Telegram Desktop*** folder on your OS. There should be ***tdata*** and maybe ***tdata_work*** and maybe something else.<br>
Encrypt for example ***tdata_work***
```bash
$ ox -e tdata_work
````
Then you can just switch between accounts easily without Telegram Premium
```bash
$ ox <output from the command above>
```

# Requirements
Go >= 1.26.4
