package top.cdmking.websm2.web.dto;

import java.util.List;

/** {@code GET /api/keys}。 */
public record KeyListResponse(List<KeyItem> items) {
}
