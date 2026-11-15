# Source this file before running anything: `source env.sh`
export JAVA_HOME="${JAVA_HOME_17:-/opt/homebrew/opt/openjdk@17}"
export PATH="$JAVA_HOME/bin:$PATH"
export REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export TAIE_JAR="$REPO_ROOT/tools/tai-e/build/tai-e-all-0.5.5-SNAPSHOT.jar"
