all:
	mkdir -p ebin
	erlc -I include -o ebin src/*.erl
	cp src/nortix.app.src ebin/nortix.app
clean:
	rm -rf ebin
