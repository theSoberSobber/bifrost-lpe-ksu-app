cmake_minimum_required(VERSION 3.22)
project(bifrostlpe)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -fno-stack-protector -fomit-frame-pointer -Wno-unused-parameter")
# Do not embed absolute build paths in the shipped .so
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ffile-prefix-map=${CMAKE_SOURCE_DIR}=/src -fdebug-prefix-map=${CMAKE_SOURCE_DIR}=/src -fmacro-prefix-map=${CMAKE_SOURCE_DIR}=/src")

add_library(bifrostlpe SHARED exploit.c loader.c)
set_target_properties(bifrostlpe PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
)
target_link_options(bifrostlpe PRIVATE -Wl,-z,max-page-size=4096)
target_link_libraries(bifrostlpe log)
