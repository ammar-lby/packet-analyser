CXXFLAGS ?= -O2 -g
override CXXFLAGS += -std=c++20 -Wall -Wextra -Wshadow -Wconversion

OBJECTS := $(patsubst src/%.cpp,build/%.o,$(wildcard src/*.cpp))

all: $(OBJECTS)

build/%.o: src/%.cpp $(wildcard src/*.hpp)
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -rf build

.PHONY: all clean
