#!/bin/sh
# What a process may do to the files of /t (the image's, Dockerfile), one line each: the check's name and
# ok, EACCES, EPERM or another error. Run as different users and with different capabilities, the lines
# are compared with Docker's (scripts/perms.sh).
t() {
  name=$1; shift
  err=$("$@" 2>&1 >/dev/null)
  if [ $? -eq 0 ]; then echo "$name ok"
  else
    case "$err" in
      *"ermission denied"*) echo "$name EACCES" ;;
      *"not permitted"*) echo "$name EPERM" ;;
      *) echo "$name fail" ;;
    esac
  fi
}
id
cat /proc/self/status | grep -E '^(Groups|CapEff|CapPrm|CapBnd):'
cp -a /t /w 2>/dev/null  # (a copy in the container's own layer, for the writes; as root only)
for d in /t /w; do
  [ -d $d ] || continue
  echo "== $d"
  t read-root600 cat $d/root600
  t read-root644 cat $d/root644
  t read-u1000_600 cat $d/u1000_600
  t read-grp640 cat $d/grp640
  t write-root644 sh -c "echo x >> $d/root644"
  t write-root666 sh -c "echo x >> $d/root666"
  t trunc-root644 sh -c ": > $d/root644"
  t truncate-root644 truncate -s 0 $d/root644
  t exec700 $d/exec700
  t exec755 $d/exec755
  t exec644 $d/exec644
  t exec711 $d/exec711
  t list-dir700 ls $d/dir700
  t read-dir700-f cat $d/dir700/f
  t list-dir711 ls $d/dir711
  t read-dir711-f cat $d/dir711/f
  t create-dir755 touch $d/dir755/new
  t create-dir777 touch $d/dir777/new
  t mkdir-dir755 mkdir $d/dir755/sub
  t rm-dir755-f rm -f $d/dir755/f
  t symlink-dir755 ln -s x $d/dir755/l
  t mv-into-dir755 mv $d/dir777/new $d/dir755/moved
  t sticky-rm-rootfile rm -f $d/sticky/rootfile
  t sticky-rm-ufile rm -f $d/sticky/ufile
  t chmod-root644 chmod 600 $d/root644
  t chmod-u1000_600 chmod 640 $d/u1000_600
  t chown-u1000_600 chown 1001 $d/u1000_600
  t chgrp-u1000_600 chgrp 2000 $d/u1000_600
  t touch-d-root666 touch -d 2001-01-01 $d/root666
  t touch-now-root666 touch $d/root666
  t touch-now-root644 touch $d/root644
  t link-root600 ln $d/root600 $d/dir777/hard
  # symbolic links: followed to their targets, whose directories are searched; in a sticky directory followed
  # by their owner's only (fs.protected_symlinks); a link's own owner (chown -h)
  t read-lnk-root600 cat $d/lnk-root600
  t read-lnk-dir700-f cat $d/lnk-dir700-f
  t list-lnk-dir700 ls $d/lnk-dir700/
  t read-lnk-dir711-f cat $d/lnk-dir711/f
  t readlink-lnk-dir700-f readlink $d/lnk-dir700-f
  t sticky-follow-rlink cat $d/sticky/rlink
  t sticky-follow-ulink cat $d/sticky/ulink
  t lchown-lnk-root600 chown -h 1001 $d/lnk-root600
  t lchown-sticky-ulink chown -h 1001 $d/sticky/ulink
  touch $d/sgid/file 2>/dev/null && echo "sgid-file $(stat -c '%g %a' $d/sgid/file)"
  mkdir $d/sgid/sub 2>/dev/null && echo "sgid-dir $(stat -c '%g %a' $d/sgid/sub)"
done
