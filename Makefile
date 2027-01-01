all:

package:
	dpkg-buildpackage -us -uc -b

test:
	./logtalk --version
	printf 'apparmor="DENIED" operation="open" profile="p" name="/x" comm="c" denied_mask="r"\n' | ./logtalk

.PHONY: all package test
