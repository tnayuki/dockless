# Files of every owner and mode the permission probe (probe.sh) needs, symbolic links to some of them, in the
# image's own layers
FROM public.ecr.aws/docker/library/alpine:3.22
RUN set -e; mkdir /t; cd /t; \
    echo secret > root600; chmod 600 root600; \
    echo open > root644; chmod 644 root644; \
    echo all > root666; chmod 666 root666; \
    echo mine > u1000_600; chown 1000:1000 u1000_600; chmod 600 u1000_600; \
    echo grp > grp640; chown 0:2000 grp640; chmod 640 grp640; \
    printf '#!/bin/sh\necho ran\n' > exec700; chmod 700 exec700; \
    printf '#!/bin/sh\necho ran\n' > exec755; chmod 755 exec755; \
    printf '#!/bin/sh\necho ran\n' > exec644; chmod 644 exec644; \
    printf '#!/bin/sh\necho ran\n' > exec711; chmod 711 exec711; \
    mkdir dir700 dir711 dir755 dir777 sticky sgid; \
    echo in > dir700/f; echo in > dir711/f; echo in > dir755/f; chmod 644 dir711/f; \
    chmod 700 dir700; chmod 711 dir711; chmod 755 dir755; chmod 777 dir777; \
    echo r > sticky/rootfile; chmod 666 sticky/rootfile; echo u > sticky/ufile; chown 1000:1000 sticky/ufile; chmod 666 sticky/ufile; \
    chmod 1777 sticky; \
    chown 0:2000 sgid; chmod 2777 sgid; \
    ln -s root600 lnk-root600; ln -s dir700/f lnk-dir700-f; ln -s dir700 lnk-dir700; ln -s dir711 lnk-dir711; \
    ln -s ../root644 sticky/rlink; ln -s ../root644 sticky/ulink; chown -h 1000:1000 sticky/ulink; \
    addgroup -g 2000 grp; adduser -D -u 1000 -G users alice; addgroup alice grp; adduser -D -u 1001 bob
COPY probe.sh /probe.sh
