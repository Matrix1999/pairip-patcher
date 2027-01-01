/*
 * PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
 * Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
 * or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
 * and Identity Crisis material apply to that upstream material and are
 * reproduced in NOTICE and THIRD_PARTY_NOTICES.md.
 */

package android.app;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
public class Activity extends Context {
    public static final int RESULT_OK = -1;
    protected void onCreate(Bundle savedInstanceState) {}
    protected void onDestroy() {}
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {}
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {}
    public void requestPermissions(String[] permissions, int requestCode) {}
    public void setContentView(View view) {}
    public void onBackPressed() {}
}
