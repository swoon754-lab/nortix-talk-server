all:
	mkdir -p ebin
	erlc -I include -o ebin src/*.erl
	cp src/nortix.app.src ebin/nortix.app
clean:
	rm -rf ebin
test: all
	mkdir -p ebin
	erlc -I include -o ebin test/*.erl
	erl -noshell -sname nortix_eunit -pa ebin -eval 'case eunit:test([nortix_recovery_tests, nortix_resume_tests], [verbose]) of ok -> halt(0); _ -> halt(1) end.'
