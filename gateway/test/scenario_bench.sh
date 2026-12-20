#!/bin/sh
# Runs gateway/test/scenario_bench.lua inside OpenResty (real shared dicts), from the
# repository root, in the gateway image (not run by CI):
#   docker run --rm --entrypoint sh -v "$PWD:/src" -w /src ghcr.io/corvus-gateway/gateway:<v> \
#     gateway/test/scenario_bench.sh
# Exits non-zero when a median is over its budget by more than half.
set -eu
src=$(pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/logs"
cat > "$dir/nginx.conf" <<CONF
error_log stderr warn;
pid $dir/nginx.pid;
master_process off;
daemon off;
events {}
http {
    access_log off;
    lua_package_path "$src/gateway/lua/?.lua;;";
    lua_shared_dict corvus_scn 16m;
    lua_shared_dict corvus_scn_sim 2m;
    lua_shared_dict corvus_ctl 1m;
    lua_shared_dict corvus_bans 1m;
    lua_shared_dict corvus_bb_q 1m;
    init_worker_by_lua_block {
        ngx.timer.at(0, function()
            local ok, err = pcall(dofile, "$src/gateway/test/scenario_bench.lua")
            if not ok then
                io.stderr:write(tostring(err), "\n")
                os.exit(2)
            end
            io.stdout:flush()
            os.exit(0)
        end)
    }
}
CONF
exec /usr/local/openresty/bin/openresty -p "$dir" -c "$dir/nginx.conf"
