package scorn.noc;

/** Added to the base Entity by the load-time transformer. */
public interface EntityExecutionState {
    boolean noc$isRetired();
    void noc$retire();
}
