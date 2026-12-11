module example.com/injectmod

go 1.21

require example.com/vulndep v0.0.0

replace example.com/vulndep => ./vulndep
