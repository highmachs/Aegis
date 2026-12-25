cmake_minimum_required(VERSION 3.24)
project(aegis_cpp_oracle LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(aegis-oracle main.cpp)
if(MSVC)
  target_compile_options(aegis-oracle PRIVATE /W4 /WX /O2)
else()
  target_compile_options(aegis-oracle PRIVATE -Wall -Wextra -Werror -O2)
endif()
