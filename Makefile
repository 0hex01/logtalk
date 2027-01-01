VERSION = 2.0

package:
	rm -rf pkg/usr
	mkdir -p pkg/usr/bin
	install -m755 logtalk pkg/usr/bin/logtalk
	ln -sf logtalk pkg/usr/bin/aa-explain
	dpkg-deb --root-owner-group --build pkg logtalk_$(VERSION)_all.deb

test:
	./logtalk --version
	printf 'apparmor="DENIED" operation="open" profile="p" name="/x" comm="c" denied_mask="r"\n' | ./logtalk

clean:
	rm -f logtalk_*_all.deb aa-explain_*_all.deb

.PHONY: package test clean

demo:
	@echo "needs root — running: sudo ./demo.sh"
	sudo ./demo.sh
