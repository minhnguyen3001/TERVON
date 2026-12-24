// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package app

import (
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func Setup(r *gin.Engine) {
	r.Use(cors.New(cors.Config{
		AllowCredentials: true,
		AllowOrigins:     []string{"*"},
	}))
}
