VERSION = 2.0

package:
	rm -rf pkg/usr
	mkdir -p pkg/usr/bin
	install -m755 aa-explain pkg/usr/bin/aa-explain
	dpkg-deb --root-owner-group --build pkg aa-explain_$(VERSION)_all.deb

test:
	./aa-explain --version
	printf 'apparmor="DENIED" operation="open" profile="p" name="/x" comm="c" denied_mask="r"\n' | ./aa-explain

clean:
	rm -f aa-explain_*_all.deb

.PHONY: package test clean

demo:
	@echo "needs root — running: sudo ./demo.sh"
	sudo ./demo.sh
