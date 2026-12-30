CXXFLAGS ?= -O2 -g
override CXXFLAGS += -std=c++20 -Wall -Wextra -Wshadow -Wconversion

OBJECTS := $(patsubst src/%.cpp,build/%.o,$(wildcard src/*.cpp))

build/analyser: $(OBJECTS)
	$(CXX) $(CXXFLAGS) $^ -o $@

build/%.o: src/%.cpp $(wildcard src/*.hpp)
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: build/analyser
	bash tests/run.sh

clean:
	rm -rf build

.PHONY: test clean
