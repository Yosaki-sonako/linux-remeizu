// SPDX-License-Identifier: GPL-2.0-only
/*
 * Renesas/Synaptics R63350 1080x1920 DSI video-mode panel, TCL/Sharp module
 * (r63350_fhd_dsi_vdo_tcl_sharp_nt50358_drv), as used in the Meizu M3 Note (M681).
 *
 * Byte/timing-exact from official stock tree:
 *  meizuosc/m681: drivers/misc/mediatek/lcm/
 *                 r63350_fhd_dsi_vdo_tcl_sharp_nt50358/
 *                 r63350_fhd_dsi_vdo_tcl_sharp_nt50358.c
 */

#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/regulator/consumer.h>

#include <drm/drm_mipi_dsi.h>
#include <drm/drm_modes.h>
#include <drm/drm_of.h>
#include <drm/drm_panel.h>
#include <drm/drm_probe_helper.h>

struct r63350 {
	struct drm_panel panel;
	struct mipi_dsi_device *dsi;
	struct gpio_desc *reset_gpio;	/* GPIO158, dedicated LCM_RST pad */
	struct regulator *vsp;		/* NT50358/TPS65132 OUTP, en = GPIO12 */
	struct regulator *vsn;		/* NT50358/TPS65132 OUTN, en = GPIO7  */
	enum drm_panel_orientation orientation;
};

static inline struct r63350 *to_r63350(struct drm_panel *panel)
{
	return container_of(panel, struct r63350, panel);
}

/*
 * VERIFIED-FROM-STOCK init sequence (r63350_fhd_dsi_vdo_tcl_sharp_nt50358.c
 * init_setting[]). Stock dsi_set_cmdq_V2 sends commands >= 0xB0 as GENERIC
 * packets (0x23/0x29) and commands < 0xB0 as DCS packets (0x05/0x15/0x39).
 */
static void r63350_init_sequence(struct mipi_dsi_multi_context *ctx)
{
	mipi_dsi_dcs_write_seq_multi(ctx, 0x11, 0x00);
	mipi_dsi_msleep(ctx, 120);

	/* Unlock Manufacturer Command Access Protect (MCAP) */
	mipi_dsi_generic_write_seq_multi(ctx, 0xb0, 0x04);
	mipi_dsi_generic_write_seq_multi(ctx, 0xb3,
					 0x14, 0x00, 0x00, 0x00, 0x00, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xb4, 0x0c, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xb6, 0x4b, 0xdb, 0x16);
	mipi_dsi_generic_write_seq_multi(ctx, 0xb8,
					 0x57, 0x3d, 0x19, 0x1e, 0x0a, 0x50, 0x50);
	mipi_dsi_generic_write_seq_multi(ctx, 0xb9,
					 0x6f, 0x3d, 0x28, 0x3c, 0x14, 0xc8, 0xc8);
	mipi_dsi_generic_write_seq_multi(ctx, 0xba,
					 0xb5, 0x33, 0x41, 0x64, 0x23, 0xa0, 0xa0);
	mipi_dsi_generic_write_seq_multi(ctx, 0xbb, 0x14, 0x14);
	mipi_dsi_generic_write_seq_multi(ctx, 0xbc, 0x37, 0x32);
	mipi_dsi_generic_write_seq_multi(ctx, 0xbd, 0x64, 0x32);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc0, 0x00);
	/* Stock table specifies count = 31 */
	mipi_dsi_generic_write_seq_multi(ctx, 0xc1,
					 0x04, 0x60, 0x00, 0x40, 0x10, 0x00, 0x58, 0x03,
					 0x00, 0x00, 0x00, 0x64, 0x84, 0x30, 0x4a, 0x00,
					 0x00, 0x9d, 0xc1, 0x01, 0x00, 0xca, 0x00, 0x00,
					 0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x02);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc2,
					 0x31, 0xf7, 0x80, 0x06, 0x08, 0x00, 0x00, 0x08);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc3, 0x00, 0x00, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc4,
					 0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					 0x00, 0x01, 0x06);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc6,
					 0x77, 0x01, 0x6e, 0x02, 0x67, 0x00, 0x00, 0x00,
					 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					 0x00, 0x04, 0x19, 0x0a, 0x77);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc7,
					 0x00, 0x12, 0x1a, 0x22, 0x31, 0x3d, 0x47, 0x56,
					 0x3a, 0x41, 0x4b, 0x57, 0x65, 0x71, 0x77, 0x00,
					 0x12, 0x1a, 0x22, 0x31, 0x3d, 0x47, 0x56, 0x3a,
					 0x41, 0x4b, 0x57, 0x65, 0x71, 0x77);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc8,
					 0x01, 0x00, 0x04, 0xff, 0xfc, 0xe2, 0xff, 0x00,
					 0x03, 0xff, 0xfe, 0xfc, 0xf0, 0x00, 0x00, 0x04,
					 0x07, 0xf7, 0xe3, 0x00, 0x04, 0xff, 0xfa, 0xfc,
					 0x00, 0x00, 0x03, 0xff, 0xfd, 0xe6, 0x00, 0x00,
					 0x00, 0x03, 0x03, 0xbf, 0x00, 0x00, 0x04, 0xff,
					 0xfb, 0xad, 0x00, 0x00, 0x03, 0xff, 0xfc, 0xda,
					 0x00, 0x00, 0x00, 0x04, 0x09, 0xfc, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xc9,
					 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00,
					 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00, 0x00,
					 0x00, 0xfc, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xca,
					 0x1d, 0xfc, 0xfc, 0xfc, 0x00, 0xca, 0xca, 0x96,
					 0x00, 0x96, 0xc0, 0xc0, 0x00, 0x82, 0x00, 0x00,
					 0x00, 0x9e, 0x00, 0x00, 0x00, 0x82, 0xff, 0x9f,
					 0x83, 0xff, 0x9f, 0x83, 0x7d, 0x00, 0x00, 0x00,
					 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					 0x00, 0x00, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xcb,
					 0xe6, 0xe0, 0xc7, 0x63, 0x00, 0x00, 0x00, 0x00,
					 0x20, 0xe0, 0x87, 0x00, 0xe8, 0x00, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xcc, 0x06);
	mipi_dsi_generic_write_seq_multi(ctx, 0xce,
					 0x55, 0x40, 0x49, 0x53, 0x59, 0x5e, 0x63, 0x68,
					 0x6e, 0x74, 0x7e, 0x8a, 0x98, 0xa8, 0xbb, 0xd0,
					 0xff, 0x04, 0x00, 0x04, 0x04, 0x42, 0x00, 0x69,
					 0x5a);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd0,
					 0x11, 0x00, 0x00, 0x56, 0xcb, 0x40, 0x19, 0x19,
					 0x09, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd1, 0x00, 0x48, 0x16, 0x0f);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd3,
					 0x1b, 0x33, 0x99, 0xbb, 0xb3, 0x33, 0x33, 0x33,
					 0x11, 0x00, 0x01, 0x00, 0x00, 0xe8, 0xa0, 0x02,
					 0x2f, 0x27, 0x33, 0x33, 0x72, 0x12, 0x8a, 0x57,
					 0x3d, 0xbc);
	/* Stock table specifies count = 3 */
	mipi_dsi_generic_write_seq_multi(ctx, 0xd4, 0x41, 0x04, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd5,
					 0x00, 0x00, 0x00, 0x01, 0x31, 0x01, 0x31);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd6, 0x01);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd7,
					 0xbf, 0xf8, 0x7f, 0xa8, 0xce, 0x3e, 0xfc, 0xc1,
					 0xe1, 0xef, 0x83, 0x07, 0x3f, 0x10, 0x7f, 0xc0,
					 0x01, 0xe7, 0x40, 0x3c, 0x00, 0xc0, 0x00, 0x00);
	mipi_dsi_generic_write_seq_multi(ctx, 0xd9, 0x20, 0x00, 0x14);
	mipi_dsi_generic_write_seq_multi(ctx, 0xdd, 0x30, 0x06, 0x23, 0x65);
	mipi_dsi_generic_write_seq_multi(ctx, 0xde, 0x00, 0x3f, 0xff, 0x10);

	mipi_dsi_dcs_write_seq_multi(ctx, 0x36, 0x00);
	mipi_dsi_dcs_write_seq_multi(ctx, 0x29, 0x00);
	mipi_dsi_msleep(ctx, 20);
}

static int r63350_prepare(struct drm_panel *panel)
{
	struct r63350 *ctx = to_r63350(panel);
	struct mipi_dsi_multi_context mctx = { .dsi = ctx->dsi };
	int ret;

	ret = regulator_enable(ctx->vsp);
	if (ret < 0)
		return ret;
	msleep(3);
	ret = regulator_enable(ctx->vsn);
	if (ret < 0) {
		regulator_disable(ctx->vsp);
		return ret;
	}
	msleep(10);

	/* Stock reset waveform: 1 (1ms) -> 0 (2ms) -> 1 (6ms) */
	gpiod_set_value_cansleep(ctx->reset_gpio, 1);
	msleep(5);
	gpiod_set_value_cansleep(ctx->reset_gpio, 0);
	msleep(5);
	gpiod_set_value_cansleep(ctx->reset_gpio, 1);
	msleep(10);

	r63350_init_sequence(&mctx);
	if (mctx.accum_err) {
		regulator_disable(ctx->vsn);
		regulator_disable(ctx->vsp);
		return mctx.accum_err;
	}

	return 0;
}

static int r63350_unprepare(struct drm_panel *panel)
{
	struct r63350 *ctx = to_r63350(panel);
	struct mipi_dsi_multi_context mctx = { .dsi = ctx->dsi };

	/* Stock lcm_sleep_registers() + lcm_suspend() */
	mipi_dsi_dcs_write_seq_multi(&mctx, 0x28);
	mipi_dsi_msleep(&mctx, 20);
	mipi_dsi_dcs_write_seq_multi(&mctx, 0x10);
	mipi_dsi_msleep(&mctx, 80);

	gpiod_set_value_cansleep(ctx->reset_gpio, 1);
	msleep(2);
	gpiod_set_value_cansleep(ctx->reset_gpio, 0);
	msleep(3);
	gpiod_set_value_cansleep(ctx->reset_gpio, 1);
	msleep(6);

	mipi_dsi_generic_write_seq_multi(&mctx, 0xb0, 0x04);
	mipi_dsi_generic_write_seq_multi(&mctx, 0xb1, 0x01);
	mipi_dsi_msleep(&mctx, 20);

	msleep(10);
	regulator_disable(ctx->vsn);
	msleep(5);
	regulator_disable(ctx->vsp);
	msleep(10);

	return mctx.accum_err;
}

/*
 * VERIFIED-FROM-STOCK timing (r63350_fhd_dsi_vdo_tcl_sharp_nt50358.c):
 *   HSA 10, HBP 50, HFP 80; VSA 4, VBP 5, VFP 16; 1080x1920.
 *   htotal 1220, vtotal 1945 -> 142.374 MHz @ 60 Hz.
 *   physical 68 x 120 mm, PLL_CLOCK = 450 MHz (900 Mbps/lane),
 *   SYNC_PULSE_VDO_MODE, 4 lanes, clk_lp_per_line_enable = 0.
 */
static const struct drm_display_mode r63350_mode = {
	.clock = (1080 + 80 + 10 + 50) * (1920 + 16 + 4 + 5) * 60 / 1000,
	.hdisplay = 1080,
	.hsync_start = 1080 + 80,		/* + HFP */
	.hsync_end = 1080 + 80 + 10,		/* + HSA */
	.htotal = 1080 + 80 + 10 + 50,		/* + HBP */
	.vdisplay = 1920,
	.vsync_start = 1920 + 16,		/* + VFP */
	.vsync_end = 1920 + 16 + 4,		/* + VSA */
	.vtotal = 1920 + 16 + 4 + 5,		/* + VBP */
	.width_mm = 68,
	.height_mm = 120,
	.type = DRM_MODE_TYPE_DRIVER | DRM_MODE_TYPE_PREFERRED,
};

static int r63350_get_modes(struct drm_panel *panel,
			    struct drm_connector *connector)
{
	struct r63350 *ctx = to_r63350(panel);

	drm_connector_set_panel_orientation(connector, ctx->orientation);

	return drm_connector_helper_get_modes_fixed(connector, &r63350_mode);
}

static enum drm_panel_orientation r63350_get_orientation(struct drm_panel *panel)
{
	struct r63350 *ctx = to_r63350(panel);

	return ctx->orientation;
}

static const struct drm_panel_funcs r63350_funcs = {
	.prepare = r63350_prepare,
	.unprepare = r63350_unprepare,
	.get_modes = r63350_get_modes,
	.get_orientation = r63350_get_orientation,
};

static int r63350_probe(struct mipi_dsi_device *dsi)
{
	struct device *dev = &dsi->dev;
	struct r63350 *ctx;
	int ret;

	ctx = devm_drm_panel_alloc(dev, struct r63350, panel, &r63350_funcs,
				   DRM_MODE_CONNECTOR_DSI);
	if (IS_ERR(ctx))
		return PTR_ERR(ctx);

	ctx->dsi = dsi;
	mipi_dsi_set_drvdata(dsi, ctx);

	ctx->reset_gpio = devm_gpiod_get_optional(dev, "reset", GPIOD_OUT_HIGH);
	if (IS_ERR(ctx->reset_gpio))
		return dev_err_probe(dev, PTR_ERR(ctx->reset_gpio),
				     "cannot get reset GPIO\n");

	ctx->vsp = devm_regulator_get(dev, "vsp");
	if (IS_ERR(ctx->vsp))
		return dev_err_probe(dev, PTR_ERR(ctx->vsp), "cannot get vsp\n");
	ctx->vsn = devm_regulator_get(dev, "vsn");
	if (IS_ERR(ctx->vsn))
		return dev_err_probe(dev, PTR_ERR(ctx->vsn), "cannot get vsn\n");

	dsi->lanes = 4;
	dsi->format = MIPI_DSI_FMT_RGB888;
	dsi->mode_flags = MIPI_DSI_MODE_VIDEO | MIPI_DSI_MODE_VIDEO_SYNC_PULSE |
			  MIPI_DSI_MODE_LPM;

	ctx->panel.prepare_prev_first = true;

	ret = of_drm_get_panel_orientation(dev->of_node, &ctx->orientation);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get orientation\n");

	ret = drm_panel_of_backlight(&ctx->panel);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get backlight\n");

	drm_panel_add(&ctx->panel);

	ret = mipi_dsi_attach(dsi);
	if (ret < 0) {
		drm_panel_remove(&ctx->panel);
		return dev_err_probe(dev, ret, "mipi_dsi_attach failed\n");
	}

	return 0;
}

static void r63350_remove(struct mipi_dsi_device *dsi)
{
	struct r63350 *ctx = mipi_dsi_get_drvdata(dsi);

	mipi_dsi_detach(dsi);
	drm_panel_remove(&ctx->panel);
}

static const struct of_device_id r63350_of_match[] = {
	{ .compatible = "tcl,r63350-sharp" },
	{ .compatible = "renesas,r63350" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, r63350_of_match);

static struct mipi_dsi_driver r63350_driver = {
	.probe = r63350_probe,
	.remove = r63350_remove,
	.driver = {
		.name = "panel-renesas-r63350",
		.of_match_table = r63350_of_match,
	},
};
module_mipi_dsi_driver(r63350_driver);

MODULE_DESCRIPTION("Renesas R63350 FHD DSI panel driver (Meizu M681 TCL/Sharp module)");
MODULE_LICENSE("GPL");
