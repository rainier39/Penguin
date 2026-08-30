#!/usr/bin/env python3
# Created by rainier39 (https://github.com/rainier39/Penguin)

import hashlib
import os
from sys import path
from sys import argv
import datetime

HELPSCREEN = """Usage: penguin [OPTIONS]...
Host Intrusion Detection System.

Options:
  -h, --help: display this screen.
  -u, --update: refresh the database, run this whenever you change any of the files that Penguin is tracking.

Report bugs: https://github.com/rainier39/Penguin/issues"""

if (len(argv) > 1):
  for i in range(1, len(argv)):
    if (argv[i].startswith("--")):
      if (argv[i] == "--help"):
        print(HELPSCREEN)
        exit(0)
    elif (argv[i].startswith("-")):
      flags = argv[i][1:]
      if "h" in flags:
        print(HELPSCREEN)
        exit(0)

# Wrapper function, assumes filepath is valid.
def sha256(filepath):
  with open(filepath, "rb") as f:
    digest = hashlib.file_digest(f, "sha256")
  return digest.hexdigest()

def addFile(filepath):
  global newdb, linenum
  if not os.path.isfile(filepath):
    log(f"Warning: invalid filepath '{filepath}' on line {linenum} in config.cfg")
  elif not os.access(filepath, os.R_OK):
    log(f"Warning: cannot read file '{filepath}' on line {linenum} in config.cfg")
  else:
    newdb.append(filepath + "," + sha256(filepath))

def log(message):
  global LOGFILE
  print(message)
  dt = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  if root:
    with open("/var/log/penguin", "at") as f:
      f.write(dt + " " + message + "\n")
  else:
    with open(LOGFILE, "at") as f:
      f.write(dt + " " + message + "\n")

SCRIPTDIR = path[0]
LOGFILE = os.path.join(SCRIPTDIR, "penguin.log")
os.chdir("/")

if (os.geteuid() != 0):
  root = False
else:
  root = True

newdb = []

# Get the config file.
configfile = os.path.join(SCRIPTDIR, "config.cfg")
if os.path.isfile(configfile):
  with open(configfile, "rt") as f:
    linenum = 0
    for line in f:
      linenum += 1
      line = line.strip()
      # Ignore comments.
      if line.startswith("#"):
        continue
      # Ignore blank lines.
      if (line == ""):
        continue
      # Ignore invalid lines.
      if "=" not in line:
        log(f"Warning: invalid entry on line {linenum} in config.cfg")
        continue
      option, value = line.split("=", 1)
      option = option.strip()
      value = value.strip()
      # File.
      if (option == "file"):
        value = os.path.expanduser(value)
        addFile(value)
      # Checking that a file does not exist.
      elif (option == "fileNot"):
        value = os.path.expanduser(value)
        if not os.path.isfile(value):
          newdb.append(value + ",")
        else:
          newdb.append(value + "," + sha256(value))
      # Partition.
      elif ((option == "partition") and root):
        if not os.path.exists(value):
          log(f"Warning: invalid partition filepath '{value}' on line {linenum} in config.cfg")
        elif not os.access(value, os.R_OK):
          log(f"Warning: cannot read partition '{value}' on line {linenum} in config.cfg")
        else:
          newdb.append(value + "," + sha256(value))
      # Directory.
      elif (option == "dir"):
        value = os.path.expanduser(value)
        if not os.path.isdir(value):
          log(f"Warning: invalid directory '{value}' on line {linenum} in config.cfg")
        else:
          entries = os.listdir(value)
          for entry in entries:
            item = os.path.join(value, entry)
            if os.path.isdir(item):
              pass
            elif os.path.isfile(item):
              addFile(item)
            else:
              log(f"Warning: invalid entry '{entry}' in directory '{value}' (line {linenum} in config.cfg)")
      # Directory, recursive.
      elif (option == "dirRec"):
        # TODO
        pass
else:
  log("Error: config file not found.")
  exit(1)

dbfile = os.path.join(SCRIPTDIR, "db.dat")
if not os.path.isfile(dbfile):
  log("DB file not found. Writing new one.")
  with open(dbfile, "wt") as f:
    for item in newdb:
      f.write(item + "\n")
else:
  olddb = []
  with open(dbfile, "rt") as f:
    for line in f:
      olddb.append(line.strip())
  
  if (newdb != olddb):
    log("Intrustion detected! Database mismatch!")
    # TODO show which files were changed, added, or removed.
  else:
    log("Ran successfully, no files have changed.")
