package top.cdmking.websm2.vault;

import java.util.ArrayList;
import java.util.List;

/** 用途位（WSK1 record.usageMask）。 */
public enum Usage {
    SIGN(1),
    SEND(2),
    RECV(4),
    VERIFY(8);

    private final int bit;

    Usage(int bit) {
        this.bit = bit;
    }

    public int bit() {
        return bit;
    }

    public static int ALL = SIGN.bit | SEND.bit | RECV.bit | VERIFY.bit;

    public static List<Usage> of(int mask) {
        List<Usage> result = new ArrayList<>();
        for (Usage u : values()) {
            if ((mask & u.bit) != 0) {
                result.add(u);
            }
        }
        return result;
    }

    public static int maskOf(List<Usage> usages) {
        int mask = 0;
        if (usages != null) {
            for (Usage u : usages) {
                mask |= u.bit;
            }
        }
        return mask;
    }
}
