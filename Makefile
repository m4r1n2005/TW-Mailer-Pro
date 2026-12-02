CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -g -pthread
COMMON = twmailer-common.cpp
SERVER = twmailer-server.cpp twmailer-auth.cpp
HEADERS = twmailer-common.hpp twmailer-auth.hpp

.PHONY: all clean test
all: twmailer-server twmailer-client

twmailer-server: $(SERVER) twmailer-ldap.cpp $(COMMON) $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ $(SERVER) twmailer-ldap.cpp $(COMMON) -lldap -llber

twmailer-client: twmailer-client.cpp $(COMMON) twmailer-common.hpp
	$(CXX) $(CXXFLAGS) -o $@ twmailer-client.cpp $(COMMON)

# Test executable uses a separate mock source, never the production executable.
tests/test-server: $(SERVER) tests/mock-ldap.cpp $(COMMON) $(HEADERS)
	$(CXX) $(CXXFLAGS) -I. -o $@ $(SERVER) tests/mock-ldap.cpp $(COMMON)

test: all tests/test-server
	python3 tests/test_protocol.py

clean:
	rm -f twmailer-server twmailer-client tests/test-server
