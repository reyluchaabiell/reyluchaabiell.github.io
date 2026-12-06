module.exports = function(eleventyConfig) {
  eleventyConfig.addPassthroughCopy({
    "src/css": "css",
    "src/img": "img",
    "src/js": "js",
    "src/certs": "certs"
  });

  eleventyConfig.addFilter("tanggalIndo", function(date) {
    return new Date(date).toLocaleDateString('id-ID', {
      day: 'numeric', month: 'short', year: 'numeric'
    });
  });

  eleventyConfig.addFilter("isoDate", function(date) {
    return new Date(date).toISOString().slice(0, 10);
  });

  // Koleksi eksplisit: postingan terbaru selalu di urutan pertama
  eleventyConfig.addCollection("writeups", function(collectionApi) {
    return collectionApi.getFilteredByTag("writeups").sort((a, b) => b.date - a.date);
  });

  // Filter recent (mengambil batas jumlah postingan)
  eleventyConfig.addFilter("recent", function(posts, limit = 4) {
    return [...(posts || [])].slice(0, limit);
  });

  // Filter related (artikel terkait berdasarkan kategori)
  eleventyConfig.addFilter("related", function(posts, category, currentUrl, limit = 3) {
    if (!category) return [];
    return [...(posts || [])]
      .filter(p => p.data.category === category && p.url !== currentUrl)
      .slice(0, limit);
  });

  return {
    dir: { input: "src", output: "_site" }
  };
};
